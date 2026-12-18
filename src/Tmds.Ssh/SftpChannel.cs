// This file is part of Tmds.Ssh which is released under MIT.
// See file LICENSE for full license details.

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Buffers;
using System.IO.Enumeration;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace Tmds.Ssh;

sealed partial class SftpChannel : IDisposable
{
    const UnixFilePermissions OwnershipPermissions = SftpClient.OwnershipPermissions;
    const UnixFilePermissions CreateFilePermissionMask = OwnershipPermissions;
    const UnixFilePermissions CreateDirectoryPermissionMask = OwnershipPermissions | UnixFilePermissions.StickyBit;
    const UnixFilePermissions PretendUMask = UnixFilePermissions.OtherWrite;

    // https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-02
    // This is the version implemented by OpenSSH.
    const uint ProtocolVersion = 3;

    internal const int MaxConcurrentTransferEntries = 64;
    const int MaxConcurrentDeleteEntries = 128;

    internal SftpChannel(ISshChannel channel, SftpClientOptions options, string? workingDirectory)
    {
        _channel = channel;
        _receiveBufferSize = _channel.ReceiveMaxPacket;
        _options = options;
        WorkingDirectory = workingDirectory ?? "";
    }

    public CancellationToken ChannelAborted
        => _channel.ChannelAborted;

    private readonly ISshChannel _channel;
    private readonly SftpClientOptions _options;

    // Limits the number of buffers concurrently used for uploading/downloading.
    private SemaphoreSlim _downloadBufferSemaphore = null!;
    private SemaphoreSlim _uploadBufferSemaphore = null!;

    private byte[]? _packetBuffer;
    private int _nextId = 5;
    private int GetNextId() => Interlocked.Increment(ref _nextId);
    private int _receiveBufferSize;
    private int _maxReadPayload;
    private int _maxWritePayload;
    private SftpExtension _supportedExtensions;
    public string WorkingDirectory { get; private set; }

    internal int MaxReadPayload // SSH_FXP_DATA payload
        => _channel.ReceiveMaxPacket
            - 4 /* packet length */ - 1 /* packet type */ - 4 /* id */ - 4 /* payload length */;

    private int GetMaxWritePayload(long expectedLength, byte[] handle)
        => Math.Min((int)Math.Min(expectedLength, (long)int.MaxValue), GetMaxWritePayload(handle));

    private int GetMaxWritePayload(byte[] handle) // SSH_FXP_WRITE payload
        => _maxWritePayload > 0 ? _maxWritePayload :
            Constants.MaxDataPacketSize // note: don't use SendMaxPacket which would assume the SFTP server knows the SSH server packet size configuration.
                - 4 /* packet length */ - 1 /* packet type */ - 4 /* id */
                - 4 /* handle length */ - handle.Length - 8 /* offset */ - 4 /* data length */;

    private int GetMaxReadPayload() // SSH_FXP_DATA payload
        => _maxReadPayload;

    private int GetMaxReadPayload(long expectedLength) // SSH_FXP_DATA payload
        => Math.Min((int)Math.Min(expectedLength, (long)int.MaxValue), GetMaxReadPayload());

    private int GetCopyBetweenSftpFilesBufferSize(long expectedLength, byte[] destinationHandle)
        => Math.Min(GetMaxReadPayload(expectedLength), GetMaxWritePayload(destinationHandle));

    internal SftpExtension EnabledExtensions => _supportedExtensions;

    private bool SupportsCopyData => (_supportedExtensions & SftpExtension.CopyData) != 0;

    public void Dispose()
    {
        _channel.Dispose();
    }

    public ValueTask<SftpFile?> OpenFileAsync(string workingDirectory, string path, SftpOpenFlags flags, FileAccess access, FileOpenOptions options, CancellationToken cancellationToken)
    {
        flags = GetOpenFlags(flags, access, options.OpenMode);

        ValueTask<SftpFile?> result = OpenFileCoreAsync(workingDirectory, path, flags, options.CreatePermissions, options, cancellationToken);

        if (options.CacheLength)
        {
            result = SetCachedLengthAsync(result, cancellationToken);
        }

        return result;
    }

    private SftpOpenFlags GetOpenFlags(SftpOpenFlags flags, FileAccess access, OpenMode mode)
    {
        if ((mode & OpenMode.Truncate) != 0)
        {
            flags |= SftpOpenFlags.Truncate;
        }
        if ((mode & OpenMode.Append) != 0)
        {
            flags |= SftpOpenFlags.Append;
        }
        flags |= (SftpOpenFlags)(access & FileAccess.ReadWrite);
        return flags;
    }

    private async ValueTask<SftpFile?> SetCachedLengthAsync(ValueTask<SftpFile?> fileOpenTask, CancellationToken cancellationToken)
    {
        SftpFile? file = await fileOpenTask.ConfigureAwait(false);
        if (file is not null)
        {
            try
            {
                long length = await file.GetLengthAsync(cancellationToken);
                file.SetCachedLength(length);
            }
            catch
            {
                file.Dispose();

                throw;
            }
        }
        return file;
    }

    private ValueTask<SftpFile?> OpenFileCoreAsync(string workingDirectory, string path, SftpOpenFlags flags, UnixFilePermissions permissions, FileOpenOptions options, CancellationToken cancellationToken)
    {
        PacketType packetType = PacketType.SSH_FXP_OPEN;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType, options);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, path);
        packet.WriteUInt((uint)flags);
        packet.WriteAttributes(permissions: permissions & CreateFilePermissionMask, fileType: UnixFileType.RegularFile);

        return ExecuteAsync<SftpFile?>(packet, id, pendingOperation, cancellationToken);
    }

    public ValueTask DeleteFileAsync(string workingDirectory, ReadOnlySpan<char> path, CancellationToken cancellationToken = default)
    {
        var (packet, id, pendingOperation) = CreatePendingOperationForDelete(PacketType.SSH_FXP_REMOVE, workingDirectory, path);
        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    private ValueTask<int> DeleteFileWithResultAsync(string workingDirectory, ReadOnlySpan<char> path, CancellationToken cancellationToken = default)
    {
        var (packet, id, pendingOperation) = CreatePendingOperationForDelete(PacketType.SSH_FXP_REMOVE, workingDirectory, path);
        return ExecuteIntAsync(packet, id, pendingOperation, cancellationToken);
    }

    public ValueTask DeleteDirectoryAsync(string workingDirectory, string path, bool recursive, SftpProgressHandler? progress, CancellationToken cancellationToken = default)
    {
        if (recursive)
        {
            return DeleteDirectoryRecursiveAsync(workingDirectory, path, progress, cancellationToken);
        }
        else
        {
            if (progress is not null)
            {
                return DeleteDirectoryWithProgressAsync(workingDirectory, path, progress, cancellationToken);
            }
            return DeleteDirectoryAsync(workingDirectory, path, cancellationToken);
        }
    }

    private ValueTask DeleteDirectoryAsync(ReadOnlySpan<char> workingDirectory, ReadOnlySpan<char> path, CancellationToken cancellationToken = default)
    {
        var (packet, id, pendingOperation) = CreatePendingOperationForDelete(PacketType.SSH_FXP_RMDIR, workingDirectory, path);
        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    private ValueTask<int> DeleteDirectoryWithResultAsync(ReadOnlySpan<char> workingDirectory, ReadOnlySpan<char> path, CancellationToken cancellationToken = default)
    {
        var (packet, id, pendingOperation) = CreatePendingOperationForDelete(PacketType.SSH_FXP_RMDIR, workingDirectory, path);
        return ExecuteIntAsync(packet, id, pendingOperation, cancellationToken);
    }

    private (Packet packet, int id, PendingOperation pendingOperation) CreatePendingOperationForDelete(PacketType packetType, ReadOnlySpan<char> workingDirectory, ReadOnlySpan<char> path)
    {
        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, path);

        return (packet, id, pendingOperation);
    }

    private async ValueTask DeleteDirectoryWithProgressAsync(string workingDirectory, string path, SftpProgressHandler progress, CancellationToken cancellationToken)
    {
        progress.CallStart(1);
        Exception? completedException = null;
        try
        {
            progress.CallEntryStart(0, UnixFileType.Directory, new SftpProgressHandler.Entry(path, sourceLength: null));
            progress.CallEntriesDiscovered();
            int result = await DeleteDirectoryWithResultAsync(workingDirectory, path, cancellationToken).ConfigureAwait(false);
            if (result == (int)SftpError.None)
            {
                progress.CallEntryCompleted(0, UnixFileType.Directory);
            }
            else
            {
                progress.CallEntrySkipped(0, UnixFileType.Directory);
            }
        }
        catch (Exception ex)
        {
            completedException = ex;
            throw;
        }
        finally
        {
            progress.CallCompleted(completedException);
        }
    }

    private async ValueTask DeleteDirectoryEntryWithProgressAsync(string path, SftpDeleteProgressHandler deleteProgress, CancellationToken cancellationToken)
    {
        int entryIndex = deleteProgress.ReserveIndex();
        deleteProgress.CallEntryStart(entryIndex, UnixFileType.Directory, new SftpProgressHandler.Entry(path, sourceLength: null));
        int result = await DeleteDirectoryWithResultAsync("", path, cancellationToken).ConfigureAwait(false);
        if (result == (int)SftpError.None)
        {
            deleteProgress.CallEntryCompleted(entryIndex, UnixFileType.Directory);
        }
        else
        {
            deleteProgress.CallEntrySkipped(entryIndex, UnixFileType.Directory);
        }
        deleteProgress.ReturnIndex(entryIndex);
    }

    private async ValueTask DeleteFileEntryWithProgressAsync(string path, UnixFileType fileType, SftpDeleteProgressHandler deleteProgress, CancellationToken cancellationToken)
    {
        int entryIndex = deleteProgress.ReserveIndex();
        deleteProgress.CallEntryStart(entryIndex, fileType, new SftpProgressHandler.Entry(path, sourceLength: null));
        int result = await DeleteFileWithResultAsync("", path, cancellationToken).ConfigureAwait(false);
        if (result == (int)SftpError.None)
        {
            deleteProgress.CallEntryCompleted(entryIndex, fileType);
        }
        else
        {
            deleteProgress.CallEntrySkipped(entryIndex, fileType);
        }
        deleteProgress.ReturnIndex(entryIndex);
    }

    private async ValueTask DeleteDirectoryRecursiveAsync(string workingDirectory, string path, SftpProgressHandler? progress, CancellationToken cancellationToken = default)
    {
        SftpDeleteProgressHandler? deleteProgress = progress is not null ? new(progress) : null;
        deleteProgress?.CallStart(MaxConcurrentDeleteEntries);
        Exception? completedException = null;
        try
        {
            path = RemotePath.ResolvePath([workingDirectory, path]);

            // Handle the case of empty directory or and directory does not exist.
            ValueTask<int> deleteTask = DeleteDirectoryWithResultAsync("", path, cancellationToken);
            ValueTask<SftpFile?> openDirTask = OpenDirectoryAsync(workingDirectory: "", path, cancellationToken);
            int deleteError = (int)SftpError.None;
            try
            {
                deleteError = await deleteTask.ConfigureAwait(false);
                // don't return yet, we need to await the openDirTask.
            }
            catch
            { } // ignore any errors and proceed with 'handle'.

            int rootEntryIndex = -1;
            {
                using SftpFile? handle = await openDirTask.ConfigureAwait(false);
                if (handle is null)
                {
                    // Directory does not exist or was removed by the deleteTask.
                    if (deleteProgress is not null)
                    {
                        rootEntryIndex = deleteProgress.ReserveIndex();
                        deleteProgress.CallEntryStart(rootEntryIndex, UnixFileType.Directory, new SftpProgressHandler.Entry(path, sourceLength: null));
                        deleteProgress.CallEntriesDiscovered();
                        if (deleteError == (int)SftpError.None)
                        {
                            // deleteTask removed the directory.
                            deleteProgress.CallEntryCompleted(rootEntryIndex, UnixFileType.Directory);
                        }
                        else
                        {
                            // Directory did not exist.
                            deleteProgress.CallEntrySkipped(rootEntryIndex, UnixFileType.Directory);
                        }
                    }
                    return;
                }

                var onGoing = new Queue<ValueTask>();

                // To ensure we don't go above the entry limit we can't queue directory deletes as a side-effect of enumerating.
                Queue<string>? completedDirectories = deleteProgress is not null ? new() : null;

                await using var enumerator = new SftpFileSystemEnumerator<object?>(
                    this,
                    path,
                    (ref SftpFileEntry entry) => (object?)null,
                    new EnumerationOptions()
                    {
                        RecurseSubdirectories = true,
                        FollowDirectoryLinks = false,
                        FollowFileLinks = false,
                        FileTypeFilter = ~UnixFileTypeFilter.Directory,
                        DirectoryCompleted = deleteProgress is not null
                            ? (ReadOnlySpan<char> dir) => completedDirectories!.Enqueue(new string(dir))
                            : (ReadOnlySpan<char> dir) => onGoing.Enqueue(DeleteDirectoryAsync("", dir, cancellationToken)),
                        ShouldInclude = deleteProgress is not null
                            ? (ref SftpFileEntry entry) => { onGoing.Enqueue(DeleteFileEntryWithProgressAsync(entry.ToPath(), entry.FileType, deleteProgress, cancellationToken)); return true; }
                            : (ref SftpFileEntry entry) => { onGoing.Enqueue(DeleteFileAsync("", entry.Path, cancellationToken)); return true; }
                    },
                    cancellationToken);
                enumerator.SetRootHandle(handle);

                try
                {
                    while (await enumerator.MoveNextAsync().ConfigureAwait(false))
                    {
                        if (completedDirectories is not null)
                        {
                            await EnqueueCompletedDirectoriesAsync(completedDirectories).ConfigureAwait(false);
                        }
                        if (onGoing.Count == MaxConcurrentDeleteEntries)
                        {
                            await onGoing.Dequeue().ConfigureAwait(false);
                        }
                        while (onGoing.TryPeek(out ValueTask first) && first.IsCompleted)
                        {
                            await onGoing.Dequeue().ConfigureAwait(false);
                        }
                    }
                    // Enqueue remaining completed directories.
                    if (completedDirectories is not null)
                    {
                        await EnqueueCompletedDirectoriesAsync(completedDirectories).ConfigureAwait(false);
                    }

                    if (deleteProgress is not null)
                    {
                        rootEntryIndex = deleteProgress.ReserveIndex();
                        deleteProgress.CallEntryStart(rootEntryIndex, UnixFileType.Directory, new SftpProgressHandler.Entry(path, sourceLength: null));
                    }
                    deleteProgress?.CallEntriesDiscovered();
                    while (onGoing.TryDequeue(out ValueTask pending))
                    {
                        await pending.ConfigureAwait(false);
                    }
                }
                finally
                {
                    while (onGoing.TryDequeue(out ValueTask pending))
                    {
                        try
                        {
                            await pending.ConfigureAwait(false);
                        }
                        catch
                        { }
                    }
                }

                async ValueTask EnqueueCompletedDirectoriesAsync(Queue<string> directories)
                {
                    while (directories.TryDequeue(out string? dir))
                    {
                        if (onGoing.Count == MaxConcurrentDeleteEntries)
                        {
                            await onGoing.Dequeue().ConfigureAwait(false);
                        }
                        onGoing.Enqueue(DeleteDirectoryEntryWithProgressAsync(dir, deleteProgress!, cancellationToken));
                    }
                }
            }

            int rootResult = await DeleteDirectoryWithResultAsync("", path, cancellationToken).ConfigureAwait(false);
            if (deleteProgress is not null)
            {
                if (rootResult == (int)SftpError.None)
                {
                    deleteProgress.CallEntryCompleted(rootEntryIndex, UnixFileType.Directory);
                }
                else
                {
                    deleteProgress.CallEntrySkipped(rootEntryIndex, UnixFileType.Directory);
                }
            }
        }
        catch (Exception ex)
        {
            completedException = ex;
            throw;
        }
        finally
        {
            deleteProgress?.CallCompleted(completedException);
        }
    }

    public ValueTask RenameAsync(string workingDirectory, string oldPath, string newPath, CancellationToken cancellationToken = default)
    {
        PacketType packetType = PacketType.SSH_FXP_RENAME;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, oldPath);
        packet.WritePath(workingDirectory, newPath);

        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    public async ValueTask CopyFileAsync(string workingDirectory, string sourcePath, string destinationPath, bool overwrite, SftpProgressHandler? progress, CancellationToken cancellationToken = default)
    {
        progress?.CallStart(1);
        Exception? completedException = null;
        try
        {
            // Get the source file attributes and open it in parallel.
            // We get the attribute to dermine the permissions for the destination path.
            ValueTask<FileEntryAttributes?> sourceAttributesTask = GetAttributesAsync(workingDirectory, sourcePath, followLinks: true, filter: [], cancellationToken);
            using SftpFile? sourceFile = await OpenFileCoreAsync(workingDirectory, sourcePath, SftpOpenFlags.Open | SftpOpenFlags.Read, default(UnixFilePermissions), SftpClient.DefaultFileOpenOptions, cancellationToken).ConfigureAwait(false);
            if (sourceFile is null)
            {
                throw new SftpException(SftpError.NoSuchFile);
            }
            // Get the attributes ignoring any errors and falling back to getting them from the handle (unlikely).
            FileEntryAttributes? sourceAttributes = null;
            try
            {
                sourceAttributes = await sourceAttributesTask;
            }
            catch
            { }
            if (sourceAttributes is null)
            {
                sourceAttributes = await sourceFile.GetAttributesAsync(cancellationToken).ConfigureAwait(false);
            }

            UnixFilePermissions permissions = sourceAttributes.Permissions & OwnershipPermissions; // Do not preserve setid bits (since the owner may change).

            // Refresh our source length from the handle (in parallel with with opening the destination file).
#pragma warning disable CS8619 // Nullability of reference types in value doesn't match target type.
            sourceAttributesTask = sourceFile.GetAttributesAsync(cancellationToken);
#pragma warning restore CS8619

            // When we are overwriting, the file may exists and be larger than the source file.
            // We could open with Truncate but then the user would lose their data if they (by accident) uses a source and destination that are the same file.
            // To avoid that, we'll truncate after copying the data instead.
            SftpOpenFlags openFlags = overwrite ? SftpOpenFlags.OpenOrCreate : SftpOpenFlags.CreateNew;
            using SftpFile? destinationFile = (await OpenFileCoreAsync(workingDirectory, destinationPath, openFlags | SftpOpenFlags.Write, permissions, SftpClient.DefaultFileOpenOptions, cancellationToken).ConfigureAwait(false));
            if (destinationFile is null)
            {
                throw new SftpException(SftpError.NoSuchFile);
            }

            // Get the length before we start writing so we know if we need to truncate.
            ValueTask<long> initialLengthTask = overwrite ? destinationFile.GetLengthAsync(cancellationToken) : ValueTask.FromResult(0L);

            long copyLength = (await sourceAttributesTask.ConfigureAwait(false))!.Length;

            progress?.CallEntryStart(index: 0, UnixFileType.RegularFile, new SftpProgressHandler.Entry(sourcePath, copyLength));
            progress?.CallEntriesDiscovered();

            if (copyLength > 0)
            {
                bool doCopyAsync = true;
                if (SupportsCopyData)
                {
                    try
                    {
                        await CopyDataAsync(sourceFile.Handle, 0, destinationFile.Handle, 0, (ulong)copyLength, cancellationToken).ConfigureAwait(false);
                        progress?.CallDataTransferred(index: 0, copyLength, copyLength);
                        doCopyAsync = false;
                    }
                    catch (SftpException ex) when (ex.Error == SftpError.Eof ||   // source has less data than copyLength (unlikely).
                                                    ex.Error == SftpError.Failure) // (maybe) source and destination are same path
                    {
                        // Fall through to async copy.
                    }
                }

                if (doCopyAsync)
                {
                    await CopyAsync(copyLength, cancellationToken).ConfigureAwait(false);
                }
            }
            else
            {
                // Treat length zero separately because some Linux file systems (like procfs) have zero lengths for files that are not empty.
                int bufferSize = Math.Min(GetMaxReadPayload(), GetMaxWritePayload(destinationFile.Handle));
                await _downloadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    await CopyToAsync(sourceFile, destinationFile, bufferSize, entryIndex: 0, progress, cancellationToken).ConfigureAwait(false);
                    copyLength = destinationFile.Position;
                }
                finally
                {
                    _downloadBufferSemaphore.Release();
                }
            }

            // Truncate if the sourceFile is smaller than the destination file's initial length.
            long initialLength = await initialLengthTask.ConfigureAwait(false);
            if (initialLength > copyLength)
            {
                await destinationFile.SetLengthAsync(copyLength).ConfigureAwait(false);
            }

            progress?.CallEntryCompleted(index: 0, UnixFileType.RegularFile);

            async ValueTask CopyAsync(long length, CancellationToken cancellationToken)
            {
                Debug.Assert(length > 0);

                int bufferSize = GetCopyBetweenSftpFilesBufferSize(length, destinationFile.Handle);

                ValueTask previous = default;

                CancellationTokenSource breakLoop = new();

                for (long offset = 0; offset < length; offset += bufferSize)
                {
                    if (!breakLoop.IsCancellationRequested)
                    {
                        await _downloadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                        previous = CopyBuffer(previous, offset, bufferSize);
                    }
                }

                await previous.ConfigureAwait(false);

                async ValueTask CopyBuffer(ValueTask previousCopy, long offset, int length)
                {
                    long startOffset = offset;
                    try
                    {
                        do
                        {
                            byte[]? buffer = null;
                            try
                            {
                                int bytesRead;
                                try
                                {
                                    if (breakLoop.IsCancellationRequested)
                                    {
                                        return;
                                    }

                                    buffer = ArrayPool<byte>.Shared.Rent(length);
                                    bytesRead = await sourceFile.ReadAtAsync(buffer.AsMemory(0, length), sourceFile.Position + offset, cancellationToken).ConfigureAwait(false);
                                    if (bytesRead == 0)
                                    {
                                        break;
                                    }

                                    // Our download buffer becomes an upload buffer.
                                    await _uploadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                                }
                                catch
                                {
                                    breakLoop.Cancel();
                                    throw;
                                }
                                finally
                                {
                                    _downloadBufferSemaphore.Release();
                                }
                                try
                                {
                                    await destinationFile.WriteAtAsync(buffer.AsMemory(0, bytesRead), offset).ConfigureAwait(false);
                                    length -= bytesRead;
                                    offset += bytesRead;
                                }
                                catch
                                {
                                    breakLoop.Cancel();
                                    throw;
                                }
                                finally
                                {
                                    if (buffer != null)
                                    {
                                        ArrayPool<byte>.Shared.Return(buffer);
                                        buffer = null;
                                    }
                                    _uploadBufferSemaphore.Release();
                                }
                            }
                            finally
                            {
                                if (buffer != null)
                                {
                                    ArrayPool<byte>.Shared.Return(buffer);
                                }
                            }
                            if (length > 0)
                            {
                                await _downloadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                            }
                        } while (length > 0);
                    }
                    finally
                    {
                        await previousCopy.ConfigureAwait(false);

                        long bytesWritten = offset - startOffset;
                        if (bytesWritten > 0)
                        {
                            progress?.CallDataTransferred(index: 0, bytesWritten, offset);
                        }
                    }
                }
            }
        }
        catch (Exception ex)
        {
            completedException = ex;
            throw;
        }
        finally
        {
            progress?.CallCompleted(completedException);
        }
    }

    // https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-extensions-00#section-7
    private ValueTask CopyDataAsync(byte[] sourceFileHandle, ulong sourceOffset, byte[] destinationFileHandle, ulong destinationOffset, ulong? length, CancellationToken cancellationToken = default)
    {
        Debug.Assert((_supportedExtensions & SftpExtension.CopyData) != 0);

        if (length == 0)
        {
            return default;
        }

        /*
            byte   SSH_FXP_EXTENDED
            uint32 request-id
            string "copy-data"
            string read-from-handle
            uint64 read-from-offset
            uint64 read-data-length
            string write-to-handle
            uint64 write-to-offset
        */
        PacketType packetType = PacketType.SSH_FXP_EXTENDED;
        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(PacketType.SSH_SFTP_STATUS_RESPONSE);
        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString("copy-data");
        packet.WriteString(sourceFileHandle);
        packet.WriteUInt64(sourceOffset);
        packet.WriteUInt64(length ?? 0);
        packet.WriteString(destinationFileHandle);
        packet.WriteUInt64(destinationOffset);
        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    public ValueTask<FileEntryAttributes?> GetAttributesAsync(string workingDirectory, string path, bool followLinks, string[]? filter, CancellationToken cancellationToken = default)
    {
        PacketType packetType = followLinks ? PacketType.SSH_FXP_STAT : PacketType.SSH_FXP_LSTAT;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType, filter);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, path);

        return ExecuteAsync<FileEntryAttributes?>(packet, id, pendingOperation, cancellationToken);
    }

    public ValueTask SetAttributesAsync(
        string workingDirectory,
        string path,
        UnixFilePermissions? permissions = default,
        (DateTimeOffset LastAccess, DateTimeOffset LastWrite)? times = default,
        long? length = default,
        (int Uid, int Gid)? ids = default,
        IEnumerable<KeyValuePair<string, Memory<byte>>>? extendedAttributes = default,
        CancellationToken cancellationToken = default)
    {
        EnsureAttributesHasValue(
            length: length,
            ids: ids,
            permissions: permissions,
            times: times,
            extendedAttributes: extendedAttributes);


        PacketType packetType = PacketType.SSH_FXP_SETSTAT;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, path);
        packet.WriteAttributes(length: length,
                               ids: ids,
                               permissions: permissions,
                               times: times,
                               extendedAttributes: extendedAttributes);

        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    internal ValueTask SetAttributesForHandleAsync(
        byte[] handle,
        long? length = default,
        (int Uid, int Gid)? ids = default,
        UnixFilePermissions? permissions = default,
        (DateTimeOffset LastAccess, DateTimeOffset LastWrite)? times = default,
        IEnumerable<KeyValuePair<string, Memory<byte>>>? extendedAttributes = default,
        CancellationToken cancellationToken = default)
    {
        EnsureAttributesHasValue(
            length: length,
            ids: ids,
            permissions: permissions,
            times: times,
            extendedAttributes: extendedAttributes);

        PacketType packetType = PacketType.SSH_FXP_FSETSTAT;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString(handle);
        packet.WriteAttributes(length: length,
                               ids: ids,
                               permissions: permissions,
                               times: times,
                               extendedAttributes: extendedAttributes);

        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    private void EnsureAttributesHasValue(
        long? length,
        (int Uid, int Gid)? ids,
        UnixFilePermissions? permissions,
        (DateTimeOffset LastAccess, DateTimeOffset LastWrite)? times,
        IEnumerable<KeyValuePair<string, Memory<byte>>>? extendedAttributes)
    {
        if (!length.HasValue &&
            !ids.HasValue &&
            !permissions.HasValue &&
            !times.HasValue &&
            (extendedAttributes is null || !extendedAttributes.Any()))
        {
            throw new ArgumentException("No value specified.");
        }
    }

    public ValueTask<string> GetLinkTargetAsync(string workingDirectory, string linkPath, CancellationToken cancellationToken = default)
    {
        PacketType packetType = PacketType.SSH_FXP_READLINK;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, linkPath);

        return ExecuteAsync<string>(packet, id, pendingOperation, cancellationToken);
    }

    public ValueTask<string> GetRealPathAsync(string workingDirectory, string path, CancellationToken cancellationToken = default)
    {
        PacketType packetType = PacketType.SSH_FXP_REALPATH;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString(path);

        return ExecuteAsync<string>(packet, id, pendingOperation, cancellationToken);
    }

    public ValueTask CreateSymbolicLinkAsync(string workingDirectory, string linkPath, string targetPath, bool overwrite, CancellationToken cancellationToken)
    {
        int id;
        Packet packet;

        if (overwrite)
        {
            id = GetNextId();

            packet = new Packet(PacketType.SSH_FXP_REMOVE);
            packet.WriteInt(id);
            packet.WritePath(workingDirectory, linkPath);

            _ = ExecuteAsync(packet, id, pendingOperation: null, cancellationToken: default);
        }

        PacketType packetType = PacketType.SSH_FXP_SYMLINK;

        id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        packet = new Packet(packetType);
        packet.WriteInt(id);
        // ... OpenSSH has these arguments swapped: https://bugzilla.mindrot.org/show_bug.cgi?id=861
        packet.WriteString(targetPath);
        packet.WritePath(workingDirectory, linkPath);

        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    private async ValueTask CreateSymbolicLinkAsync(string workingDirectory, string linkPath, string targetPath, bool overwrite, int entryIndex, string sourcePath, SftpProgressHandler progress, CancellationToken cancellationToken)
    {
        progress.CallEntryStart(entryIndex, UnixFileType.SymbolicLink, new SftpProgressHandler.Entry(sourcePath, sourceLength: null));
        await CreateSymbolicLinkAsync(workingDirectory, linkPath, targetPath, overwrite, cancellationToken).ConfigureAwait(false);
        progress.CallEntryCompleted(entryIndex, UnixFileType.SymbolicLink);
    }

    public ValueTask<SftpFile?> OpenDirectoryAsync(string workingDirectory, string path, CancellationToken cancellationToken = default)
    {
        PacketType packetType = PacketType.SSH_FXP_OPENDIR;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, path);

        // note: Return as 'SftpFile' so it gets Disposed in case the open is cancelled.
        return ExecuteAsync<SftpFile?>(packet, id, pendingOperation, cancellationToken);
    }

    public ValueTask CreateDirectoryAsync(string workingDirectory, string path, bool createParents = false, UnixFilePermissions permissions = SftpClient.DefaultCreateDirectoryPermissions, CancellationToken cancellationToken = default)
        => CreateDirectoryAsync(workingDirectory, path, createParents, permissions, entryIndex: 0, sourcePath: null, progress: null, cancellationToken);

    private async ValueTask CreateDirectoryAsync(string workingDirectory, string path, bool createParents, UnixFilePermissions permissions, int entryIndex, string? sourcePath, SftpProgressHandler? progress, CancellationToken cancellationToken)
    {
        progress?.CallEntryStart(entryIndex, UnixFileType.Directory, new SftpProgressHandler.Entry(sourcePath ?? "", sourceLength: null));

        // This method doesn't throw if the target directory already exists.
        // We run a SSH_FXP_STAT in parallel with the SSH_FXP_MKDIR to check if the target directory already exists.
        ValueTask<FileEntryAttributes?> checkExists = GetAttributesAsync(workingDirectory, path, followLinks: true /* allow the path to be a link to a dir */, filter: [], cancellationToken);
        ValueTask mkdir = CreateNewDirectoryAsync(workingDirectory, path, createParents, SftpClient.DefaultCreateDirectoryPermissions, cancellationToken);

        try
        {
            await mkdir.ConfigureAwait(false);
            await IsDirectory(checkExists).ConfigureAwait(false);
        }
        catch (SftpException ex) when (ex.Error == SftpError.Failure)
        {
            if (await IsDirectory(checkExists).ConfigureAwait(false))
            {
                progress?.CallEntryCompleted(entryIndex, UnixFileType.Directory);
                return;
            }

            throw;
        }

        progress?.CallEntryCompleted(entryIndex, UnixFileType.Directory);

        async ValueTask<bool> IsDirectory(ValueTask<FileEntryAttributes?> checkExists)
        {
            try
            {
                FileEntryAttributes? attributes = await checkExists.ConfigureAwait(false);
                return attributes?.FileType == UnixFileType.Directory;
            }
            catch
            {
                return false;
            }
        }
    }

    public async ValueTask CreateNewDirectoryAsync(string workingDirectory, string path, bool createParents = false, UnixFilePermissions permissions = SftpClient.DefaultCreateDirectoryPermissions, CancellationToken cancellationToken = default)
    {
        if (createParents)
        {
            CreateParents(path);
        }

        await CreateNewDirectory(workingDirectory, path.AsSpan(), awaitable: true, permissions, cancellationToken).ConfigureAwait(false);

        void CreateParents(string path)
        {
            ReadOnlySpan<char> span = RemotePath.TrimEndingDirectorySeparators(path);
            int offset = 1;
            int idx;
            while ((idx = span.Slice(offset).IndexOf(RemotePath.DirectorySeparatorChar)) != -1)
            {
                offset += idx;
                // note: parent directories are created using the default permissions, not the permissions arg.
                _ = CreateNewDirectory(workingDirectory, span.Slice(0, offset), awaitable: false, permissions: SftpClient.DefaultCreateDirectoryPermissions, cancellationToken: default);
                offset++;
            }
        }
    }

    public async ValueTask UploadDirectoryEntriesAsync(string workingDirectory, string localDirPath, string remoteDirPath, UploadEntriesOptions? options, SftpProgressHandler? progress, CancellationToken cancellationToken = default)
    {
        int maxConcurrentEntries = options?.MaxConcurrentEntries ?? MaxConcurrentTransferEntries;
        progress?.CallStart(maxConcurrentEntries);
        Exception? completedException = null;
        try
        {
            options ??= SftpClient.DefaultUploadEntriesOptions;
            bool overwrite = options.Overwrite;
            bool includeSubdirectories = options.IncludeSubdirectories;

            localDirPath = Path.GetFullPath(localDirPath);
            int trimLocalDirectory = localDirPath.Length;
            if (!LocalPath.EndsInDirectorySeparator(localDirPath))
            {
                trimLocalDirectory++;
            }
            remoteDirPath = RemotePath.EnsureTrailingSeparator(remoteDirPath);

            bool followFileLinks = options.FollowFileLinks;
            bool followDirectoryLinks = options.FollowDirectoryLinks;

            char[] pathBuffer = ArrayPool<char>.Shared.Rent(RemotePath.MaxPathLength);
            var fse = new FileSystemEnumerable<(string LocalPath, string RemotePath, UnixFileType Type, long Length)>(localDirPath,
                            (ref FileSystemEntry entry) =>
                            {
                                string localPath = entry.ToFullPath();
                                using ValueStringBuilder remotePathBuilder = new(pathBuffer);
                                remotePathBuilder.Append(remoteDirPath);
                                remotePathBuilder.AppendLocalPathToRemotePath(localPath.AsSpan(trimLocalDirectory));
                                var attributes = entry.Attributes;
                                bool isLink = (attributes & FileAttributes.ReparsePoint) != 0;
                                UnixFileType type;
                                if ((attributes & FileAttributes.Directory) != 0)
                                {
                                    type = (isLink && !followDirectoryLinks) ? UnixFileType.SymbolicLink
                                                                            : UnixFileType.Directory;
                                }
                                else
                                {
                                    type = isLink ? UnixFileType.SymbolicLink
                                                : UnixFileType.RegularFile;
                                }

                                long length = entry.Length;
                                return (localPath, remotePathBuilder.ToString(), type, length);
                            },
                            new System.IO.EnumerationOptions()
                            {
                                RecurseSubdirectories = includeSubdirectories
                            });

            LocalFileEntryPredicate? shouldRecurse = options.ShouldRecurse;
            if (includeSubdirectories && (!followDirectoryLinks || shouldRecurse is not null))
            {
                fse.ShouldRecursePredicate = (ref FileSystemEntry entry) =>
                {
                    bool isLink = (entry.Attributes & FileAttributes.ReparsePoint) != 0;
                    if (isLink && !followDirectoryLinks)
                    {
                        return false;
                    }

                    if (shouldRecurse is null)
                    {
                        return true;
                    }

                    LocalFileEntry localFileEntry = new LocalFileEntry(ref entry);
                    return shouldRecurse(ref localFileEntry);
                };
            }
            LocalFileEntryPredicate? shouldInclude = options.ShouldInclude;
            if (!includeSubdirectories || shouldInclude is not null)
            {
                fse.ShouldIncludePredicate = (ref FileSystemEntry entry) =>
                {
                    bool isLink = (entry.Attributes & FileAttributes.ReparsePoint) != 0;
                    if (!includeSubdirectories &&
                        (entry.Attributes & FileAttributes.Directory) != 0 &&
                        (followDirectoryLinks || !isLink))
                    {
                        return false;
                    }

                    if (shouldInclude is not null)
                    {
                        LocalFileEntry localFileEntry = new LocalFileEntry(ref entry);
                        return shouldInclude(ref localFileEntry);
                    }

                    return true;
                };
            }

            var onGoing = new Queue<ValueTask>();
            try
            {
                if (options.TargetDirectoryCreation == TargetDirectoryCreation.CreateNew)
                {
                    await CreateNewDirectoryAsync(workingDirectory, remoteDirPath, createParents: false, GetPermissionsForDirectory(localDirPath), cancellationToken).ConfigureAwait(false);
                }
                else if (options.TargetDirectoryCreation is TargetDirectoryCreation.Create or TargetDirectoryCreation.CreateWithParents)
                {
                    bool createParents = options.TargetDirectoryCreation == TargetDirectoryCreation.CreateWithParents;
                    onGoing.Enqueue(CreateDirectoryAsync(workingDirectory, remoteDirPath, createParents, GetPermissionsForDirectory(localDirPath), cancellationToken));
                }

                // Track the last directory that is known to exist to avoid calling CreateDirectoryAsync for each item in the same directory.
                string lastRemoteDirectory = remoteDirPath;
                bool shouldEnsureParentDirectories = shouldInclude is not null;

                foreach (var item in fse)
                {
                    if (onGoing.Count == maxConcurrentEntries)
                    {
                        await onGoing.Dequeue().ConfigureAwait(false);
                    }
                    int entryIndex = progress?.ReserveIndex64() ?? 0;
                    switch (item.Type)
                    {
                        case UnixFileType.Directory:
                            onGoing.Enqueue(CreateDirectoryAsync(workingDirectory, item.RemotePath, shouldEnsureParentDirectories, GetPermissionsForDirectory(item.LocalPath), entryIndex, item.LocalPath, progress, cancellationToken));
                            lastRemoteDirectory = item.RemotePath;
                            break;
                        case UnixFileType.RegularFile:
                            if (shouldEnsureParentDirectories)
                            {
                                lastRemoteDirectory = EnsureParentRemoteDirectory(lastRemoteDirectory, item.RemotePath);
                            }
                            onGoing.Enqueue(UploadFileFromPathAsync(workingDirectory, item.LocalPath, item.RemotePath, item.Length, overwrite, permissions: null, progress, entryIndex, singleFile: false, cancellationToken));
                            break;
                        case UnixFileType.SymbolicLink:
                            if (shouldEnsureParentDirectories)
                            {
                                lastRemoteDirectory = EnsureParentRemoteDirectory(lastRemoteDirectory, item.RemotePath);
                            }
                            FileInfo file = new FileInfo(item.LocalPath);
                            FileSystemInfo? linkTarget;
                            if (followFileLinks &&
                                (linkTarget = file.ResolveLinkTarget(returnFinalTarget: true))?.Exists == true)
                            {
                                // Pass linkTarget.Length because item.Length is the length of the link target path.
                                onGoing.Enqueue(UploadFileFromPathAsync(workingDirectory, item.LocalPath, item.RemotePath, ((FileInfo)linkTarget).Length, overwrite, permissions: null, progress, entryIndex, singleFile: false, cancellationToken));
                            }
                            else
                            {
                                string? targetPath = file.LinkTarget;
                                if (targetPath is null)
                                {
                                    throw new IOException($"Can not determine link target path of '{item.LocalPath}'.");
                                }
                                if (OperatingSystem.IsWindows())
                                {
                                    targetPath = targetPath.Replace('\\', '/');
                                }
                                onGoing.Enqueue(progress is not null
                                    ? CreateSymbolicLinkAsync(workingDirectory, item.RemotePath, targetPath, overwrite, entryIndex, item.LocalPath, progress, cancellationToken)
                                    : CreateSymbolicLinkAsync(workingDirectory, item.RemotePath, targetPath, overwrite, cancellationToken));
                            }
                            break;
                        default:
                            break;
                    }
                }

                progress?.CallEntriesDiscovered();
                while (onGoing.TryDequeue(out ValueTask pending))
                {
                    await pending.ConfigureAwait(false);
                }
            }
            finally
            {
                while (onGoing.TryDequeue(out ValueTask pending))
                {
                    try
                    {
                        await pending.ConfigureAwait(false);
                    }
                    catch
                    { }
                }
                ArrayPool<char>.Shared.Return(pathBuffer);
            }

            string EnsureParentRemoteDirectory(string lastDirectory, string itemPath)
            {
                int lastSeparator = itemPath.LastIndexOf(RemotePath.DirectorySeparatorChar);
                if (lastSeparator <= 0)
                {
                    return lastDirectory;
                }
                ReadOnlySpan<char> parentPath = itemPath.AsSpan(0, lastSeparator);
                bool isSameOrParentOfCurrent =
                    lastDirectory.AsSpan().StartsWith(parentPath) &&
                    (lastDirectory.Length == parentPath.Length || lastDirectory[parentPath.Length] == RemotePath.DirectorySeparatorChar);
                if (!isSameOrParentOfCurrent)
                {
                    lastDirectory = new string(parentPath);
                    ValueTask createDirTask = CreateDirectoryAsync(workingDirectory, lastDirectory, createParents: true, SftpClient.DefaultCreateDirectoryPermissions, cancellationToken);
                    onGoing.Enqueue(createDirTask);
                }
                return lastDirectory;
            }
        }
        catch (Exception ex)
        {
            completedException = ex;
            throw;
        }
        finally
        {
            progress?.CallCompleted(completedException);
        }
    }

    private static UnixFilePermissions GetPermissionsForDirectory(string directoryPath)
    {
        const UnixFilePermissions Default = SftpClient.DefaultCreateDirectoryPermissions & ~PretendUMask;
#if NET7_0_OR_GREATER
        if (!OperatingSystem.IsWindows())
        {
            return File.GetUnixFileMode(directoryPath).ToUnixFilePermissions();
        }
        return Default; // TODO: do something better on Windows?
#else
        return Default;
#endif
    }

    private static UnixFilePermissions GetPermissionsForFile(SafeFileHandle fileHandle)
    {
        const UnixFilePermissions Default = SftpClient.DefaultCreateFilePermissions & ~PretendUMask;
#if NET7_0_OR_GREATER
        if (!OperatingSystem.IsWindows())
        {
            return File.GetUnixFileMode(fileHandle).ToUnixFilePermissions();
        }
        return Default; // TODO: do something better on Windows?
#else
        return Default;
#endif
    }

    public ValueTask UploadFileAsync(string workingDirectory, string localPath, string remotePath, bool overwrite, UnixFilePermissions? permissions, SftpProgressHandler? progress, CancellationToken cancellationToken)
        => UploadFileFromPathAsync(workingDirectory, localPath, remotePath, length: null, overwrite, permissions, progress, entryIndex: 0, singleFile: true, cancellationToken);

    private async ValueTask UploadFileFromPathAsync(string workingDirectory, string localPath, string remotePath, long? length, bool overwrite, UnixFilePermissions? permissions, SftpProgressHandler? progress, int entryIndex, bool singleFile, CancellationToken cancellationToken)
    {
        if (singleFile)
        {
            progress?.CallStart(1);
        }

        FileStream? localFile = null;
        try
        {
            localFile = new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);
            permissions ??= GetPermissionsForFile(localFile.SafeFileHandle);
        }
        catch (Exception ex)
        {
            localFile?.Dispose();
            if (singleFile)
            {
                progress?.CallCompleted(ex);
            }
            throw;
        }

        using (localFile)
        {
            await UploadFileCoreAsync(workingDirectory, localFile, remotePath, length, overwrite, permissions.Value, progress, entryIndex, localPath, singleFile, cancellationToken).ConfigureAwait(false);
        }
    }

    public ValueTask UploadFileAsync(string workingDirectory, Stream source, string remotePath, bool overwrite, UnixFilePermissions permissions, SftpProgressHandler? progress, CancellationToken cancellationToken)
    {
        progress?.CallStart(1);
        return UploadFileCoreAsync(workingDirectory, source, remotePath, length: null, overwrite, permissions, progress, entryIndex: 0, sourcePath: "", singleFile: true, cancellationToken);
    }

    private async ValueTask UploadFileCoreAsync(string workingDirectory, Stream source, string remotePath, long? length, bool overwrite, UnixFilePermissions permissions, SftpProgressHandler? progress, int entryIndex, string sourcePath, bool singleFile, CancellationToken cancellationToken)
    {
        Exception? completedException = null;
        try
        {
            // directory upload, emit start sync when the method gets called.
            if (!singleFile)
            {
                Debug.Assert(length is not null);
                progress?.CallEntryStart(entryIndex, UnixFileType.RegularFile, new SftpProgressHandler.Entry(sourcePath, length));
            }

            SftpOpenFlags openFlags = overwrite
                ? SftpOpenFlags.OpenOrCreate | SftpOpenFlags.Truncate
                : SftpOpenFlags.CreateNew;
            using SftpFile? remoteFile = (await OpenFileCoreAsync(workingDirectory, remotePath, openFlags | SftpOpenFlags.Write, permissions, SftpClient.DefaultFileOpenOptions, cancellationToken).ConfigureAwait(false));
            if (remoteFile is null)
            {
                throw new SftpException(SftpError.NoSuchFile);
            }

            // Pipeline the writes when the source is a sync, seekable Stream.
            // Treat length zero separately because some Linux file systems (like procfs) have zero lengths for files that are not empty.
            bool pipelineSyncWrites = source.CanSeek && IsSyncStream(source) && source.Length > 0;

            if (!pipelineSyncWrites)
            {
                if (singleFile)
                {
                    progress?.CallEntryStart(entryIndex, UnixFileType.RegularFile, new SftpProgressHandler.Entry(sourcePath, length));
                    progress?.CallEntriesDiscovered();
                }

                await _uploadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    await CopyToAsync(source, remoteFile, GetMaxWritePayload(remoteFile.Handle), entryIndex, progress, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    _uploadBufferSemaphore.Release();
                }

                await remoteFile.CloseAsync(cancellationToken).ConfigureAwait(false);
            }
            else
            {
                length ??= source.Length;

                if (singleFile)
                {
                    progress?.CallEntryStart(entryIndex, UnixFileType.RegularFile, new SftpProgressHandler.Entry(sourcePath, length));
                    progress?.CallEntriesDiscovered();
                }

                ValueTask previous = default;
                long startOffset = source.Position;
                long bytesSuccesfullyWritten = 0;
                CancellationTokenSource breakLoop = new();
                int maxWritePayload = GetMaxWritePayload(length.Value, remoteFile.Handle);

                for (long offset = 0; offset < length; offset += maxWritePayload)
                {
                    if (!breakLoop.IsCancellationRequested)
                    {
                        await _uploadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                        int copyLength = (int)Math.Min((long)maxWritePayload, length.Value - offset);
                        previous = CopyBuffer(previous, offset, copyLength);
                    }
                }

                bool ignorePositionUpdateException = false;
                try
                {
                    await previous.ConfigureAwait(false);

                    await remoteFile.CloseAsync(cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    ignorePositionUpdateException = true;

                    throw;
                }
                finally
                {
                    // Set the position to what was succesfully written.
                    try
                    {
                        source.Position = startOffset + bytesSuccesfullyWritten;
                    }
                    catch when (ignorePositionUpdateException)
                    { }
                }

                async ValueTask CopyBuffer(ValueTask previousCopy, long offset, int length)
                {
                    try
                    {
                        byte[]? buffer = null;
                        try
                        {
                            if (breakLoop.IsCancellationRequested)
                            {
                                return;
                            }

                            buffer = ArrayPool<byte>.Shared.Rent(length);
                            int remaining = length;
                            long readOffset = startOffset + offset;
                            do
                            {
                                int bytesRead;
                                lock (breakLoop) // Ensure only one thread is reading the Stream concurrently.
                                {
                                    source.Position = readOffset;
                                    bytesRead = source.Read(buffer.AsSpan(length - remaining, remaining));
                                }
                                if (bytesRead == 0)
                                {
                                    throw new IOException("Unexpected end of file. The source was truncated during the upload.");
                                }
                                remaining -= bytesRead;
                                readOffset += bytesRead;
                            } while (remaining > 0);

                            await remoteFile.WriteAtAsync(buffer.AsMemory(0, length), offset, cancellationToken).ConfigureAwait(false);
                        }
                        catch
                        {
                            length = 0; // Assume nothing was written succesfully.
                            breakLoop.Cancel();
                            throw;
                        }
                        finally
                        {
                            if (buffer != null)
                            {
                                ArrayPool<byte>.Shared.Return(buffer);
                            }
                            _uploadBufferSemaphore.Release();
                        }
                    }
                    finally
                    {
                        await previousCopy.ConfigureAwait(false);

                        if (length > 0)
                        {
                            // Update with our length after the previous write completed succesfully.
                            bytesSuccesfullyWritten += length;

                            progress?.CallDataTransferred(entryIndex, length, offset + length);
                        }
                    }
                }
            }

            progress?.CallEntryCompleted(entryIndex, UnixFileType.RegularFile);
        }
        catch (Exception ex)
        {
            completedException = ex;
            throw;
        }
        finally
        {
            if (singleFile)
            {
                progress?.CallCompleted(completedException);
            }
        }
    }

    private static async ValueTask CopyToAsync(Stream source, Stream destination, int bufferSize, int entryIndex, SftpProgressHandler? progress, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(bufferSize);
        try
        {
            long offset = 0;
            int bytesRead;
            while ((bytesRead = await source.ReadAsync(buffer.AsMemory(0, bufferSize), cancellationToken).ConfigureAwait(false)) > 0)
            {
                await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                offset += bytesRead;
                progress?.CallDataTransferred(entryIndex, bytesRead, offset);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    // Consider it okay to do sync operation on these types of streams.
    private static bool IsSyncStream(Stream stream)
        => stream is MemoryStream or FileStream;

    private IAsyncEnumerable<T> GetDirectoryEntriesAsync<T>(string path, SftpFileEntryTransform<T> transform, EnumerationOptions options)
        => new SftpFileSystemEnumerable<T>(this, path, transform, options);

    public async ValueTask DownloadDirectoryEntriesAsync(string workingDirectory, string remoteDirPath, string localDirPath, DownloadEntriesOptions? options, SftpProgressHandler? progress, CancellationToken cancellationToken = default)
    {
        int maxConcurrentEntries = options?.MaxConcurrentEntries ?? MaxConcurrentTransferEntries;
        progress?.CallStart(maxConcurrentEntries);
        Exception? completedException = null;
        try
        {
            options ??= SftpClient.DefaultDownloadEntriesOptions;

            const UnixFileTypeFilter SupportedFileTypes =
                UnixFileTypeFilter.RegularFile |
                UnixFileTypeFilter.Directory |
                UnixFileTypeFilter.SymbolicLink;
            UnixFileTypeFilter unsupportedFileTypes = options.FileTypeFilter & ~SupportedFileTypes;
            if (unsupportedFileTypes != 0)
            {
                throw new NotSupportedException($"{nameof(options.FileTypeFilter)} includes unsupported file types: {unsupportedFileTypes}. {nameof(options.FileTypeFilter)} may only include {SupportedFileTypes}.");
            }

            bool localDirExists = Directory.Exists(localDirPath);
            bool canCreate = options.TargetDirectoryCreation is TargetDirectoryCreation.CreateNew or TargetDirectoryCreation.Create or TargetDirectoryCreation.CreateWithParents;
            bool mustCreate = options.TargetDirectoryCreation is TargetDirectoryCreation.CreateNew;
            if (!localDirExists && canCreate)
            {
                bool canCreateParents = options.TargetDirectoryCreation == TargetDirectoryCreation.CreateWithParents;
                if (!canCreateParents)
                {
                    if (!Directory.Exists(Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(localDirPath)))))
                    {
                        throw new DirectoryNotFoundException($"Directory parent not found for {localDirPath}.");
                    }
                }
                Directory.CreateDirectory(localDirPath);
            }
            else if (localDirExists && mustCreate)
            {
                throw new IOException($"Target directory already exists: {localDirPath}");
            }

            bool overwrite = options.Overwrite;
            DownloadEntriesOptions.ReplaceCharacters replaceInvalidCharacters = options.ReplaceInvalidCharacters ?? throw new ArgumentNullException(nameof(options.ReplaceInvalidCharacters));

            remoteDirPath = RemotePath.ResolvePath([workingDirectory, remoteDirPath]);
            workingDirectory = "";

            int trimRemoteDirectory = remoteDirPath.Length;
            if (remoteDirPath.Length != 0 && !RemotePath.EndsInDirectorySeparator(remoteDirPath))
            {
                trimRemoteDirectory++;
            }
            localDirPath = LocalPath.EnsureTrailingSeparator(localDirPath);

            // Track the last directory that is known to exist to avoid calling Directory.CreateDirectory for each item in the same directory.
            string lastDirectory = localDirPath;

            char[] pathBuffer = ArrayPool<char>.Shared.Rent(4096);
            var fse = GetDirectoryEntriesAsync<(string LocalPath, string RemotePath, UnixFileType Type, UnixFilePermissions Permissions, long Length)>(
                remoteDirPath,
                (ref SftpFileEntry entry) =>
                {
                    string remotePath = entry.ToPath();
                    string localPath;
                    ReadOnlySpan<char> relativePath = remotePath.AsSpan(trimRemoteDirectory);
                    if (!LocalPath.IsRemotePathValidLocalSubPath(relativePath))
                    {
                        relativePath = replaceInvalidCharacters(relativePath, LocalPath.InvalidLocalPathChars, pathBuffer);
                        using ValueStringBuilder localPathBuilder = new(pathBuffer);
                        // relativePath may used pathBuffer for storage
                        // append it first so we don't overwrite it with localDirPath.
                        localPathBuilder.Append(relativePath);
                        localPathBuilder.Insert(0, localDirPath);
                        localPath = localPathBuilder.ToString();
                    }
                    else
                    {
                        using ValueStringBuilder localPathBuilder = new(pathBuffer);
                        localPathBuilder.Append(localDirPath);
                        localPathBuilder.Append(relativePath);
                        localPath = localPathBuilder.ToString();
                    }

                    return (localPath, remotePath, entry.FileType, entry.Permissions, entry.Length);
                },
                new EnumerationOptions()
                {
                    RecurseSubdirectories = options.IncludeSubdirectories,
                    FollowDirectoryLinks = options.FollowDirectoryLinks,
                    FollowFileLinks = options.FollowFileLinks,
                    FileTypeFilter = options.FileTypeFilter & ~(options.IncludeSubdirectories ? 0 : UnixFileTypeFilter.Directory),
                    ShouldInclude = options.ShouldInclude,
                    ShouldRecurse = options.ShouldRecurse
                });

            var onGoing = new Queue<ValueTask>();
            try
            {
                await foreach (var item in fse.WithCancellation(cancellationToken).ConfigureAwait(false))
                {
                    if (onGoing.Count == maxConcurrentEntries)
                    {
                        await onGoing.Dequeue().ConfigureAwait(false);
                    }
                    int entryIndex = progress?.ReserveIndex64() ?? 0;
                    switch (item.Type)
                    {
                        case UnixFileType.Directory:
                            progress?.CallEntryStart(entryIndex, UnixFileType.Directory, new SftpProgressHandler.Entry(item.RemotePath, sourceLength: null));
                            bool exists = Directory.Exists(item.LocalPath);
                            if (!exists)
                            {
                                CreateLocalDirectory(item.LocalPath, item.Permissions);
                            }
                            lastDirectory = item.LocalPath;
                            progress?.CallEntryCompleted(entryIndex, UnixFileType.Directory);
                            break;
                        case UnixFileType.RegularFile:
                            lastDirectory = EnsureParentDirectory(lastDirectory, item.LocalPath);
                            onGoing.Enqueue(DownloadFileCoreAsync(workingDirectory, item.RemotePath, item.LocalPath, destination: null, item.Length, overwrite, item.Permissions, throwIfNotFound: false, progress, entryIndex, item.RemotePath, singleFile: false, cancellationToken));
                            break;
                        case UnixFileType.SymbolicLink:
                            lastDirectory = EnsureParentDirectory(lastDirectory, item.LocalPath);
                            onGoing.Enqueue(DownloadLinkAsync(workingDirectory, item.RemotePath, item.LocalPath, overwrite, entryIndex, progress, cancellationToken));
                            break;
                        default:
                            throw new NotSupportedException($"Downloading file type '{item.Type}' is not supported.");
                    }
                }

                progress?.CallEntriesDiscovered();
                while (onGoing.TryDequeue(out ValueTask pending))
                {
                    await pending.ConfigureAwait(false);
                }
            }
            finally
            {
                while (onGoing.TryDequeue(out ValueTask pending))
                {
                    try
                    {
                        await pending.ConfigureAwait(false);
                    }
                    catch
                    { }
                }
                ArrayPool<char>.Shared.Return(pathBuffer);
            }

            static string EnsureParentDirectory(string lastDirectory, string itemPath)
            {
                ReadOnlySpan<char> parentPath = Path.GetDirectoryName(itemPath.AsSpan());
                bool isSameOrParentOfCurrent =
                    lastDirectory.AsSpan().StartsWith(parentPath) &&
                    (lastDirectory.Length == parentPath.Length || LocalPath.IsDirectorySeparator(lastDirectory[parentPath.Length]));
                if (!isSameOrParentOfCurrent)
                {
                    lastDirectory = new string(parentPath);
                    Directory.CreateDirectory(lastDirectory);
                }
                return lastDirectory;
            }
        }
        catch (Exception ex)
        {
            completedException = ex;
            throw;
        }
        finally
        {
            progress?.CallCompleted(completedException);
        }
    }

    private static void CreateLocalDirectory(string path, UnixFilePermissions permissions)
    {
#if NET7_0_OR_GREATER
        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(path);
        }
        else
        {
            Directory.CreateDirectory(path, (permissions & CreateDirectoryPermissionMask).ToUnixFileMode());
        }
#else
        Directory.CreateDirectory(path);
#endif
    }

    private static FileStream OpenFileStream(string path, FileMode mode, FileAccess access, FileShare share, UnixFilePermissions permissions)
    {
        var options = new FileStreamOptions()
        {
            Mode = mode,
            BufferSize = 0,
            Access = access,
            Share = share
        };
#if NET7_0_OR_GREATER
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = (permissions & CreateFilePermissionMask).ToUnixFileMode();
        }
#endif
        return new FileStream(path, options);
    }

    private async ValueTask DownloadLinkAsync(string workingDirectory, string remotePath, string localPath, bool overwrite, int entryIndex, SftpProgressHandler? progress, CancellationToken cancellationToken)
    {
        progress?.CallEntryStart(entryIndex, UnixFileType.SymbolicLink, new SftpProgressHandler.Entry(remotePath, sourceLength: null));

        bool exists =
#if NET7_0_OR_GREATER
             Path.Exists(localPath);
#else
         File.Exists(localPath) || Directory.Exists(localPath);
#endif
        if (!overwrite && exists)
        {
            throw new IOException($"The file '{localPath}' already exists.");
        }

        // note: the remote server is expected to return a path that has forward slashes, also when that server runs on Windows.
        string targetPath = await GetLinkTargetAsync(workingDirectory, remotePath, cancellationToken).ConfigureAwait(false);
        if (exists)
        {
            File.Delete(localPath);
        }
        File.CreateSymbolicLink(localPath, targetPath);

        progress?.CallEntryCompleted(entryIndex, UnixFileType.SymbolicLink);
    }

    public ValueTask DownloadFileAsync(string workingDirectory, string remoteFilePath, string localFilePath, bool overwrite, SftpProgressHandler? progress, CancellationToken cancellationToken = default)
    {
        progress?.CallStart(1);
        return DownloadFileCoreAsync(workingDirectory, remoteFilePath, localFilePath, destination: null, length: null, overwrite, permissions: null, throwIfNotFound: true, progress, entryIndex: 0, remoteFilePath, singleFile: true, cancellationToken);
    }

    public ValueTask DownloadFileAsync(string workingDirectory, string remotePath, Stream destination, SftpProgressHandler? progress, CancellationToken cancellationToken = default)
    {
        progress?.CallStart(1);
        return DownloadFileCoreAsync(workingDirectory, remotePath, localPath: null, destination, length: null, overwrite: false, permissions: null, throwIfNotFound: true, progress, entryIndex: 0, remotePath, singleFile: true, cancellationToken);
    }

    private async ValueTask DownloadFileCoreAsync(string workingDirectory, string remotePath, string? localPath, Stream? destination, long? length, bool overwrite, UnixFilePermissions? permissions, bool throwIfNotFound, SftpProgressHandler? progress, int entryIndex, string sourcePath, bool singleFile, CancellationToken cancellationToken)
    {
        Exception? completedException = null;
        try
        {
            // directory download, emit start sync when the method gets called.
            if (!singleFile)
            {
                Debug.Assert(length is not null);
                progress?.CallEntryStart(entryIndex, UnixFileType.RegularFile, new SftpProgressHandler.Entry(sourcePath, length));
            }

            // Call GetAttributesAsync in parallel with OpenFileAsync.
            // We don't need to pass the CancellationToken since GetAttributesAsync will complete before the awaited OpenFileAsync completes.
            ValueTask<FileEntryAttributes?> getAttributes = length == null || permissions == null ? GetAttributesAsync(workingDirectory, remotePath, followLinks: true, filter: []) : default;

            using SftpFile? remoteFile = await OpenFileAsync(workingDirectory, remotePath, SftpOpenFlags.Open, FileAccess.Read, SftpClient.DefaultFileOpenOptions, cancellationToken).ConfigureAwait(false);
            if (remoteFile is null)
            {
                if (throwIfNotFound)
                {
                    throw new SftpException(SftpError.NoSuchFile);
                }
                if (!singleFile)
                {
                    progress?.CallEntrySkipped(entryIndex, UnixFileType.RegularFile);
                }
                return;
            }

            if (length == null || permissions == null)
            {
                FileEntryAttributes? attributes = await getAttributes.ConfigureAwait(false);
                if (attributes is null) // unlikely
                {
                    attributes = await remoteFile.GetAttributesAsync(cancellationToken).ConfigureAwait(false);
                }
                length = attributes.Length;
                permissions = attributes.Permissions;
            }

            if (singleFile)
            {
                progress?.CallEntryStart(entryIndex, UnixFileType.RegularFile, new SftpProgressHandler.Entry(sourcePath, length));
                progress?.CallEntriesDiscovered();
            }

            using FileStream? localFile = localPath is null ? null : OpenFileStream(localPath, overwrite ? FileMode.Create : FileMode.CreateNew, FileAccess.Write, FileShare.None, permissions.Value);
            destination ??= localFile;

            Debug.Assert(destination is not null);

            // Treat length zero separately because some Linux file systems (like procfs) have zero lengths for files that are not empty.
            if (length == 0)
            {
                await _downloadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    await CopyToAsync(remoteFile, destination, GetMaxReadPayload(), entryIndex, progress, cancellationToken).ConfigureAwait(false);
                }
                finally
                {
                    _downloadBufferSemaphore.Release();
                }
            }
            else
            {
                bool writeSync = IsSyncStream(destination);

                ValueTask previous = default;
                CancellationTokenSource? breakLoop = length > 0 ? new() : null;

                int maxPayload = GetMaxReadPayload(length.Value);
                for (long offset = 0; offset < length; offset += maxPayload)
                {
                    Debug.Assert(breakLoop is not null);
                    if (!breakLoop.IsCancellationRequested)
                    {
                        await _downloadBufferSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                        long remaining = length.Value - offset;
                        previous = CopyBuffer(previous, offset, remaining > maxPayload ? maxPayload : (int)remaining);
                    }
                }

                await previous.ConfigureAwait(false);

                async ValueTask CopyBuffer(ValueTask previousCopy, long remoteOffset, int length)
                {
                    byte[]? buffer = null;
                    try
                    {
                        try
                        {
                            if (breakLoop.IsCancellationRequested)
                            {
                                // previousCopy will throw.
                                return;
                            }

                            buffer = ArrayPool<byte>.Shared.Rent(length);
                            int remaining = length;
                            long position = remoteOffset;
                            do
                            {
                                int bytesRead = await remoteFile.ReadAtAsync(buffer.AsMemory(length - remaining, remaining), position, cancellationToken).ConfigureAwait(false);
                                if (bytesRead == 0)
                                {
                                    // Unexpected EOF.
                                    throw new SftpException(SftpError.Eof);
                                }
                                position += bytesRead;
                                remaining -= bytesRead;
                            } while (remaining > 0);
                        }
                        // Wait for the previous buffer to be written so we're writing sequentially to the file.
                        finally
                        {
                            await previousCopy.ConfigureAwait(false);
                        }

                        if (writeSync)
                        {
                            destination.Write(buffer.AsSpan(0, length));
                        }
                        else
                        {
                            await destination.WriteAsync(buffer.AsMemory(0, length), cancellationToken).ConfigureAwait(false);
                        }

                        progress?.CallDataTransferred(entryIndex, length, remoteOffset + length);
                    }
                    catch
                    {
                        breakLoop.Cancel();
                        throw;
                    }
                    finally
                    {
                        if (buffer != null)
                        {
                            ArrayPool<byte>.Shared.Return(buffer);
                        }
                        _downloadBufferSemaphore.Release();
                    }
                }
            }

            await remoteFile.CloseAsync(cancellationToken).ConfigureAwait(false);

            progress?.CallEntryCompleted(entryIndex, UnixFileType.RegularFile);
        }
        catch (Exception ex)
        {
            completedException = ex;
            throw;
        }
        finally
        {
            if (singleFile)
            {
                progress?.CallCompleted(completedException);
            }
        }
    }

    private ValueTask CreateNewDirectory(string workingDirectory, ReadOnlySpan<char> path, bool awaitable, UnixFilePermissions permissions, CancellationToken cancellationToken)
    {
        PacketType packetType = PacketType.SSH_FXP_MKDIR;

        int id = GetNextId();
        PendingOperation? pendingOperation = awaitable ? CreatePendingOperation(packetType) : null;

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WritePath(workingDirectory, path);
        packet.WriteAttributes(permissions: permissions & CreateDirectoryPermissionMask, fileType: UnixFileType.Directory);

        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    internal async Task ProtocolInitAsync(CancellationToken cancellationToken)
    {
        {
            using Packet packet = new Packet(PacketType.SSH_FXP_INIT);
            packet.WriteUInt(ProtocolVersion);
            await _channel.WriteAsync(packet.Data, cancellationToken).ConfigureAwait(false);
        }
        // In parallel with the init, get the remote working dir.
        bool getWorkingDirectory = string.IsNullOrEmpty(WorkingDirectory);
        if (getWorkingDirectory)
        {
            using Packet packet = new Packet(PacketType.SSH_FXP_REALPATH);
            packet.WriteInt(GetNextId());
            packet.WriteString(".");
            await _channel.WriteAsync(packet.Data, cancellationToken).ConfigureAwait(false);
        }
        // Optimistically assume the server supports limits, so we can make the request in parallel.
        {
            using Packet packet = new Packet(PacketType.SSH_FXP_EXTENDED);
            packet.WriteInt(GetNextId());
            packet.WriteString("limits@openssh.com");
            await _channel.WriteAsync(packet.Data, cancellationToken).ConfigureAwait(false);
        }
        {
            ReadOnlyMemory<byte> versionPacket = await ReadPacketAsync(cancellationToken).ConfigureAwait(false);
            CheckNonZeroLength(versionPacket);
            HandleVersionPacket(versionPacket.Span);
        }
        if (getWorkingDirectory)
        {
            ReadOnlyMemory<byte> pathPacket = await ReadPacketAsync(cancellationToken).ConfigureAwait(false);
            CheckNonZeroLength(pathPacket);
            HandleWorkingDirectoryPacket(pathPacket.Span);
        }
        {
            ReadOnlyMemory<byte> limitsPacket = await ReadPacketAsync(cancellationToken).ConfigureAwait(false);
            CheckNonZeroLength(limitsPacket);
            HandleLimitsResponse(limitsPacket.Span);
        }

        _ = ReadAllPacketsAsync();
        _ = SendPacketsAsync();

        void CheckNonZeroLength(ReadOnlyMemory<byte> packet)
        {
            if (packet.Length == 0)
            {
                throw new SshChannelException("Channel closed during SFTP protocol initialization.");
            }
        }
    }

    private void HandleLimitsResponse(ReadOnlySpan<byte> limitsPacket)
    {
        ulong maxReadLength = 0;
        ulong maxWriteLength = 0;
        ulong maxPacketLength = 0;

        PacketReader reader = new(limitsPacket);
        PacketType type = reader.ReadPacketType();
        reader.ReadInt(); // id
        if (type == PacketType.SSH_FXP_STATUS)
        {
            Debug.Assert(reader.ReadUInt() == (uint)SftpError.Unsupported);
        }
        else if (type == PacketType.SSH_FXP_EXTENDED_REPLY)
        {
            maxPacketLength = reader.ReadUInt64(); // max-packet-length
            maxReadLength = reader.ReadUInt64(); // max-read-length
            maxWriteLength = reader.ReadUInt64(); // max-write-length
            reader.ReadUInt64(); // max-open-handles
        }
        else
        {
            throw new SshChannelException($"Expected packet SSH_FXP_STATUS/SSH_FXP_EXTENDED_REPLY, but received {type}.");
        }

        // Put an upper bound on the max payloads to limit the size of the buffers we'll request from .NET.
        // The value is chosen to match OpenSSH default limits.
        // It could be made configurable via SFTPClientOptions.
        const ulong MaxBufferSize = 256 * 1024;

        // As a minimum use what is expected to fit in a default SSH packet.
        const int MinReadPayloadSize = Constants.MaxDataPacketSize - 4 /* packet length */ - 1 /* packet type */ - 4 /* id */ - 4 /* payload length */;
        maxReadLength = Math.Min(MaxBufferSize, Math.Max(maxReadLength, MinReadPayloadSize));
        _maxReadPayload = (int)maxReadLength;

        // When the server doesn't support limits, let the receive buffer to be up to twice the channel packet size.
        // Limit the buffer to be less than 1024 more than what the server can send us as a read payload.
        _receiveBufferSize = maxPacketLength > 0 ? (int)Math.Min(maxPacketLength, maxReadLength + 1024) : 2 * _channel.ReceiveMaxPacket;

        // GetMaxWritePayload determines the actual payload when this is zero.
        maxWriteLength = Math.Min(MaxBufferSize, maxWriteLength);
        _maxWritePayload = (int)maxWriteLength;

        // Upper bound on the number of channel buffers when channel window is too high to be an effective bound.
        const int MaxBuffers = 256;

        // Scale the number of concurrent buffers to match the channel window size.
        // Buffers beyond what the window can hold would just block on channel writes.
        // Downloads are bounded by our receive window, uploads by the peer's receive window (our send window).
        int maxDownloadBuffers = Math.Clamp(_channel.ReceiveWindowSize / _maxReadPayload, 1, MaxBuffers);
        int writePayload = _maxWritePayload > 0 ? _maxWritePayload : Constants.MaxDataPacketSize;
        int maxUploadBuffers = (int)Math.Clamp(_channel.AvailableSendWindow / (uint)writePayload, 1u, (uint)MaxBuffers);
        _downloadBufferSemaphore = new SemaphoreSlim(maxDownloadBuffers, maxDownloadBuffers);
        _uploadBufferSemaphore = new SemaphoreSlim(maxUploadBuffers, maxUploadBuffers);
    }

    internal ValueTask<byte[]> ReadDirAsync(SftpFile file, CancellationToken cancellationToken)
    {
        PacketType packetType = PacketType.SSH_FXP_READDIR;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString(file.Handle);

        return ExecuteAsync<byte[]>(packet, id, pendingOperation, cancellationToken);
    }

    internal byte[] StealPacketBuffer()
    {
        var packetBuffer = _packetBuffer!;
        _packetBuffer = null;
        return packetBuffer;
    }

    internal static void ReturnStolenBuffer(byte[] buffer)
    {
        // Safe to call with Array.Empty<byte>() (EOF marker) — ArrayPool ignores zero-length returns.
        ArrayPool<byte>.Shared.Return(buffer);
    }

    [AsyncMethodBuilder(typeof(PoolingAsyncValueTaskMethodBuilder<>))]
    private async ValueTask<ReadOnlyMemory<byte>> ReadPacketAsync(CancellationToken cancellationToken)
    {
        if (_packetBuffer is null)
        {
            _packetBuffer = ArrayPool<byte>.Shared.Rent(_receiveBufferSize);
        }
        int totalReceived = 0;

        // Read packet length.
        do
        {
            Memory<byte> readBuffer = new Memory<byte>(_packetBuffer, totalReceived, 4 - totalReceived);
            (ChannelReadType type, int bytesRead) = await _channel.ReadAsync(readBuffer, default, cancellationToken).ConfigureAwait(false);
            if (type == ChannelReadType.Closed)
            {
                return default;
            }
            if (type != ChannelReadType.StandardOutput)
            {
                continue;
            }
            totalReceived += bytesRead;
        } while (totalReceived < 4);

        int packetLength = BinaryPrimitives.ReadInt32BigEndian(_packetBuffer);
        int totalReceiveLength = packetLength + 4;

        if (totalReceiveLength > _packetBuffer.Length)
        {
            if (totalReceiveLength > _receiveBufferSize)
            {
                throw new InvalidDataException($"SFTP packet is {totalReceiveLength} bytes on channel with a {_receiveBufferSize} limit.");
            }

            // _receiveBufferSize changed since we've allocated the buffer.
            // Reallocate the buffer to match the new size.
            ArrayPool<byte>.Shared.Return(_packetBuffer);
            _packetBuffer = ArrayPool<byte>.Shared.Rent(_receiveBufferSize);
        }

        // Read packet.
        while (totalReceived < totalReceiveLength)
        {
            Memory<byte> readBuffer = new Memory<byte>(_packetBuffer, totalReceived, totalReceiveLength - totalReceived);
            (ChannelReadType type, int bytesRead) = await _channel.ReadAsync(readBuffer, default, cancellationToken).ConfigureAwait(false);
            if (type != ChannelReadType.StandardOutput)
            {
                throw new InvalidDataException($"Unexpected data type: {type}");
            }
            totalReceived += bytesRead;
        }
        return new ReadOnlyMemory<byte>(_packetBuffer, 4, packetLength);
    }

    private async Task SendPacketsAsync()
    {
        bool sendPackets = true;
        await foreach (Packet packet in _pendingSends.Reader.ReadAllAsync().ConfigureAwait(false))
        {
            if (sendPackets)
            {
                try
                {
                    await _channel.WriteAsync(packet.Data, cancellationToken: default).ConfigureAwait(false);
                }
                catch
                {
                    sendPackets = false;
                }
            }
            packet.Dispose();
        }
    }

    private async Task ReadAllPacketsAsync()
    {
        try
        {
            do
            {
                ReadOnlyMemory<byte> packet = await ReadPacketAsync(cancellationToken: default).ConfigureAwait(false);
                if (packet.Length == 0)
                {
                    throw new SshChannelException("Channel closed by peer.");
                }
                int id = BinaryPrimitives.ReadInt32BigEndian(packet.Span.Slice(1));
                if (_pendingOperations.Remove(id, out PendingOperation? operation))
                {
                    operation.HandleReply(this, packet.Span);
                }
            } while (true);
        }
        catch (Exception ex)
        {
            _channel.Abort(ex);
        }
        finally
        {
            // Return pooled packet buffer.
            if (_packetBuffer is not null)
            {
                ArrayPool<byte>.Shared.Return(_packetBuffer);
                _packetBuffer = null;
            }

            // No additional sends can be queued.
            _pendingSends.Writer.Complete();

            // Complete pending operations.
            foreach (var item in _pendingOperations)
            {
                if (_pendingOperations.TryRemove(item.Key, out PendingOperation? removed))
                {
                    removed.HandleClose();
                }
            }
        }
    }

    private void HandleVersionPacket(ReadOnlySpan<byte> packet)
    {
        PacketReader reader = new(packet);

        PacketType type = reader.ReadPacketType();

        if (type != PacketType.SSH_FXP_VERSION)
        {
            throw new SshChannelException($"Expected packet SSH_FXP_VERSION, but received {type}.");
        }

        uint version = reader.ReadUInt();
        if (version != ProtocolVersion)
        {
            throw new SshOperationException($"Unsupported protocol version {version}.");
        }

        SftpExtension supportedExtensions = default;
        while (!reader.Remainder.IsEmpty)
        {
            ReadOnlySpan<byte> extensionName = reader.ReadStringAsSpan();
            ReadOnlySpan<byte> extensionData = reader.ReadStringAsSpan();

            if (extensionName.SequenceEqual("copy-data"u8) && extensionData.SequenceEqual("1"u8))
            {
                supportedExtensions |= SftpExtension.CopyData;
            }
        }

        _supportedExtensions = supportedExtensions & ~_options.DisabledExtensions;
    }

    private void HandleWorkingDirectoryPacket(ReadOnlySpan<byte> packet)
    {
        PacketReader reader = new(packet);
        PacketType type = reader.ReadPacketType();
        if (type != PacketType.SSH_FXP_NAME)
        {
            throw new SshChannelException($"Expected packet SSH_FXP_NAME, but received {type}.");
        }
        reader.ReadInt(); // id
        reader.ReadInt(); // count
        WorkingDirectory = reader.ReadString(); // filename
    }

    internal ValueTask<int> ReadFileAsync(byte[] handle, long offset, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        PacketType packetType = PacketType.SSH_FXP_READ;

        if (buffer.Length > GetMaxReadPayload())
        {
            buffer = buffer.Slice(0, GetMaxReadPayload());
        }

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);
        pendingOperation.Buffer = buffer;

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString(handle);
        packet.WriteInt64(offset);
        packet.WriteInt(buffer.Length);

        return ExecuteIntAsync(packet, id, pendingOperation, cancellationToken);
    }
    internal ValueTask<FileEntryAttributes> GetAttributesForHandleAsync(byte[] handle, string[]? filter, CancellationToken cancellationToken = default)
    {
        PacketType packetType = PacketType.SSH_FXP_FSTAT;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType, filter);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString(handle);

        return ExecuteAsync<FileEntryAttributes>(packet, id, pendingOperation, cancellationToken);
    }

    internal ValueTask WriteFileAsync(byte[] handle, long offset, ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        if (buffer.Length <= GetMaxWritePayload(handle))
        {
            return WriteFileSingleAsync(handle, offset, buffer, cancellationToken);
        }
        else
        {
            return WriteFileMultiAsync(handle, offset, buffer, cancellationToken);
        }
    }

    private async ValueTask WriteFileMultiAsync(byte[] handle, long offset, ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        while (!buffer.IsEmpty)
        {
            int writeLength = GetMaxWritePayload(buffer.Length, handle);

            await WriteFileSingleAsync(handle, offset, buffer.Slice(0, writeLength), cancellationToken).ConfigureAwait(false);

            buffer = buffer.Slice(writeLength);
            offset += writeLength;
        }
    }

    internal ValueTask WriteFileSingleAsync(byte[] handle, long offset, ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        Debug.Assert(buffer.Length <= GetMaxWritePayload(handle));

        PacketType packetType = PacketType.SSH_FXP_WRITE;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);
        pendingOperation.Buffer = MemoryMarshal.AsMemory(buffer);

        Packet packet = new Packet(packetType, payloadSize:
                                                        4   /* id */
                                                        + Packet.GetStringLength(handle)
                                                        + 8 /* offset */
                                                        + Packet.GetStringLength(buffer.Span));
        packet.WriteInt(id);
        packet.WriteString(handle);
        packet.WriteInt64(offset);
        packet.WriteString(buffer);

        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    internal void CloseFile(byte[] handle)
    {
        PacketType packetType = PacketType.SSH_FXP_CLOSE;

        int id = GetNextId();

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString(handle);

        _ = ExecuteAsync(packet, id, pendingOperation: null, cancellationToken: default);
    }

    internal ValueTask CloseFileAsync(byte[] handle, CancellationToken cancellationToken)
    {
        PacketType packetType = PacketType.SSH_FXP_CLOSE;

        int id = GetNextId();
        PendingOperation pendingOperation = CreatePendingOperation(packetType);

        Packet packet = new Packet(packetType);
        packet.WriteInt(id);
        packet.WriteString(handle);

        return ExecuteAsync(packet, id, pendingOperation, cancellationToken);
    }

    private sealed class SftpDeleteProgressHandler
    {
        private readonly SftpProgressHandler _handler;
        private int _nextIndex = 64;
        private ConcurrentStack<int>? _returnedIndexes;

        internal SftpDeleteProgressHandler(SftpProgressHandler handler)
        {
            _handler = handler;
        }

        internal int ReserveIndex()
        {
            if (_handler.TryReserveIndex(out int index))
            {
                return index;
            }
            _returnedIndexes ??= new();
            if (_returnedIndexes.TryPop(out index))
            {
                return index;
            }
            return Interlocked.Increment(ref _nextIndex) - 1;
        }

        internal void ReturnIndex(int index)
        {
            if (index < 64)
            {
                _handler.ReturnIndex(index);
            }
            else
            {
                _returnedIndexes?.Push(index);
            }
        }

        internal void CallStart(int maxConcurrentEntries) => _handler.CallStart(maxConcurrentEntries);
        internal void CallCompleted(Exception? exception) => _handler.CallCompleted(exception);
        internal void CallEntryStart(int index, UnixFileType type, SftpProgressHandler.Entry entry) => _handler.CallEntryStart(index, type, entry);
        internal void CallEntryCompleted(int index, UnixFileType type) => _handler.CallEntryCompleted(index, type);
        internal void CallEntrySkipped(int index, UnixFileType type) => _handler.CallEntrySkipped(index, type);
        internal void CallEntriesDiscovered() => _handler.CallEntriesDiscovered();
    }
}
