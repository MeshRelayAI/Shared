namespace Mesh.Shared;

/// <summary>
/// Limits for the device-to-device file frames. Files are any stored item with a content type; the frames
/// carry the stored ciphertext, encrypted again end to end by the frame, and the Relay only forwards them.
/// </summary>
public static class FileTransferLimits
{
    /// <summary>Largest piece one chunk carries: a 1 MiB segment, its tag and the file header.</summary>
    public const int MaxPieceBytes = (1024 * 1024) + 1024;

    /// <summary>Most pieces one request asks for, which is also how many are in flight per device.</summary>
    public const int MaxPiecesPerRequest = 2;

    /// <summary>Most item ids one file.have question or answer lists.</summary>
    public const int MaxHaveIds = 256;

    /// <summary>Longest item id, including a variant suffix such as ".preview".</summary>
    public const int MaxIdChars = 64;

    /// <summary>Largest stored file the frames move.</summary>
    public const long MaxFileBytes = 4L * 1024 * 1024 * 1024;

    public static bool IsValidId(string? id)
        => id is { Length: > 0 and <= MaxIdChars }
           && id.All(c => c is >= 'a' and <= 'z' or >= '0' and <= '9' or '.' or '-' or '_');
}

/// <summary>
/// file.have.v1. A question lists ids and has <see cref="Reply"/> false; the answer echoes
/// <see cref="RequestId"/> and lists only the ids the answering device holds in full.
/// </summary>
public sealed record FileHavePayload(string RequestId, IReadOnlyList<string> Ids, bool Reply = false);

/// <summary>file.request.v1: asks for the stored bytes of one item from <see cref="Offset"/>, up to <see cref="Pieces"/> pieces.</summary>
public sealed record FileRequestPayload(string RequestId, string Id, long Offset, int Pieces = 1);

/// <summary>
/// file.chunk.v1: one piece of a stored file starting at <see cref="Offset"/>, base64 in <see cref="Data"/>.
/// <see cref="Total"/> is the stored length. An answer without data carries an <see cref="Error"/>
/// such as <see cref="FileTransferErrors.NotFound"/>.
/// </summary>
public sealed record FileChunkPayload(string RequestId, string Id, long Offset, long Total, string? Data, string? Error = null);

public static class FileTransferErrors
{
    public const string NotFound = "not_found";
    public const string BadRequest = "bad_request";
    public const string Busy = "busy";
}