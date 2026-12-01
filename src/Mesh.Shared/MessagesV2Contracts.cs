using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Mesh.Shared;

/// <summary>
/// Messages v2: contact messaging outside Protocol 9 replication. Protocol 9 syncs only between one
/// account's own devices; a message to another account is an individually signed payload, encrypted
/// to the recipient's trusted device keys and handed to the relay with <see cref="SendMessage"/>.
/// The relay delivers it live, or keeps one encrypted copy in the recipient's inbox, or
/// answers not_online so the sender retries.
/// </summary>
public static class MessagesV2Protocol
{
    public const int Version = 1;

    // Client -> relay hub invocations.
    public const string SendMessage = "SendMessage";
    public const string CollectInbox = "CollectInbox";
    public const string AckInbox = "AckInbox";

    // Relay -> client event. Payload: MessageV2Delivery.
    public const string Deliver = "MessageV2";

    public const int MaxIdLength = 128;
    public const int MaxDevicesPerEnvelope = 32;

    /// <summary>
    /// The one size limit for a message to another account, live or kept in the inbox. Messages carry
    /// text only; own-device sync keeps <see cref="MessageLimits.MaxEnvelopeBodyBytes"/>.
    /// </summary>
    public const int MaxCiphertextBytes = 64 * 1024;
    public const int MaxCollectBatch = 100;
    public const int MaxAckBatch = 200;
    public const int MaxRefIds = 200;
    public const int MaxTextChars = MaxCiphertextBytes;

    /// <summary>Domain separation for the sender's signature over the exact payload text.</summary>
    public const string SignatureDomain = "mesh.message.v2|";

    public static bool IsValidId(string? id)
        => !string.IsNullOrWhiteSpace(id)
           && id.Length <= MaxIdLength
           && id.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or ':');

    public static string NormalizeHandle(string? handle)
        => (handle ?? "").Trim().TrimStart('@').ToLowerInvariant();
}

/// <summary>Coarse envelope classes the relay may see. They drive push wakes and quotas only.</summary>
public static class MessageV2Classes
{
    public const string Message = "message";
    public const string Receipt = "receipt";
    public const string Group = "group";

    public static bool IsKnown(string? value) => value is Message or Receipt or Group;

    /// <summary>Receipts never wake a device with a visible notification.</summary>
    public static bool IsNotificationWorthy(string? value) => value is Message or Group;
}

/// <summary>The only payload kinds another account may send. Everything else is rejected.</summary>
public static class MessageV2Kinds
{
    public const string ChatMessage = "chat.message";
    public const string ReceiptDelivered = "receipt.delivered";
    public const string ReceiptRead = "receipt.read";
    public const string GroupUpdate = "group.update";
    public const string GroupMessage = "group.message";

    public static bool IsAllowed(string? kind)
        => kind is ChatMessage or ReceiptDelivered or ReceiptRead or GroupUpdate or GroupMessage;

    public static string ClassFor(string kind) => kind switch
    {
        ReceiptDelivered or ReceiptRead => MessageV2Classes.Receipt,
        GroupUpdate or GroupMessage => MessageV2Classes.Group,
        _ => MessageV2Classes.Message
    };
}

public static class MessageV2SendCodes
{
    /// <summary>At least one recipient device received it live.</summary>
    public const string Delivered = "delivered";
    /// <summary>No recipient device was online; one copy waits in the recipient's inbox.</summary>
    public const string Stored = "stored";
    /// <summary>No recipient device was online and the recipient has no inbox. Retry later.</summary>
    public const string NotOnline = "not_online";
    public const string RateLimited = "rate_limited";
    public const string TooLarge = "too_large";
    public const string Invalid = "invalid";
    public const string UnknownRecipient = "unknown_recipient";
    public const string InboxFull = "inbox_full";
    public const string DeviceRevoked = "device_revoked";
    public const string Unauthenticated = "unauthenticated";

    /// <summary>True for outcomes a retry cannot fix.</summary>
    public static bool IsPermanent(string? code) => code is TooLarge or Invalid or UnknownRecipient;
}

/// <summary>What a client hands the relay. The relay never sees the payload or its signature.</summary>
public sealed record MessageV2Envelope(
    string Id,
    string ToHandle,
    IReadOnlyList<string> ToDevices,
    string Class,
    string Ciphertext);

/// <summary>What a recipient device receives, live or from its inbox. The relay stamps the sender and time.</summary>
public sealed record MessageV2Delivery(
    string Id,
    string FromHandle,
    string FromDevice,
    string ToHandle,
    string Class,
    string Ciphertext,
    DateTimeOffset AcceptedAt,
    bool FromInbox = false);

public sealed record MessageV2SendResult(
    bool Accepted,
    string Code,
    int DeliveredDevices = 0,
    int? RetryAfterMs = null)
{
    public static MessageV2SendResult Reject(string code, int? retryAfterMs = null) => new(false, code, 0, retryAfterMs);
}

public sealed record MessageV2InboxBatch(IReadOnlyList<MessageV2Delivery> Items, bool More);

/// <summary>The signed content. <see cref="From"/>, <see cref="FromDevice"/> and <see cref="To"/> sit inside the signature.</summary>
public sealed record MessageV2Payload(
    int V,
    string Kind,
    string Id,
    string From,
    string FromDevice,
    string To,
    long SentAtMs,
    string? Text = null,
    IReadOnlyList<string>? RefIds = null,
    string? GroupId = null,
    GroupSnapshotPayload? Group = null,
    int GroupVersion = 0);

/// <summary>The encrypted plaintext: the exact payload text and the sender device's signature over it.</summary>
public sealed record MessageV2Sealed(string Payload, string Signature);

public enum MessageV2OpenError
{
    None = 0,
    NotForThisAccount = 1,
    NoKeySlot = 2,
    Undecryptable = 3,
    Malformed = 4,
    UnsupportedVersion = 5,
    RouteMismatch = 6,
    UnknownSenderKey = 7,
    BadSignature = 8
}

/// <summary>A decrypted payload whose relay route matched but whose signature is not yet verified.</summary>
public sealed record MessageV2Unsealed(MessageV2Payload Payload, string PayloadText, string Signature);

/// <summary>Seals and opens v2 payloads: sign-then-encrypt with the existing ECIES multi-device crypto.</summary>
public static class MessageV2Codec
{
    // Nothing is escaped that JSON allows raw: text costs its UTF-8 size and the envelope size is exact.
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    public static string Serialize(MessageV2Payload payload) => JsonSerializer.Serialize(payload, Json);

    public static string SignatureMessage(string payloadText) => MessagesV2Protocol.SignatureDomain + payloadText;

    /// <summary>Signs and encrypts one payload to the given device keys. Throws when no key is usable.</summary>
    public static string Seal(MessageV2Payload payload, string senderPrivateKeyB64, IEnumerable<string> recipientDeviceKeysB64)
    {
        ArgumentNullException.ThrowIfNull(payload);
        var text = Serialize(payload);
        var signature = MeshCrypto.Sign(senderPrivateKeyB64, SignatureMessage(text));
        var sealedJson = JsonSerializer.Serialize(new MessageV2Sealed(text, signature), Json);
        return MessageCrypto.EncryptCompact(sealedJson, recipientDeviceKeysB64)
               ?? throw new InvalidOperationException("No usable recipient device key.");
    }

    /// <summary>The exact size in bytes of <see cref="Seal"/>'s output for this payload and number of recipient devices.</summary>
    public static int SealedLength(MessageV2Payload payload, int recipientDevices)
    {
        ArgumentNullException.ThrowIfNull(payload);
        // A P-256 signature is always 64 bytes: 88 characters of base64.
        var sealedJson = JsonSerializer.Serialize(new MessageV2Sealed(Serialize(payload), new string('A', 88)), Json);
        return MessageCrypto.CompactEncryptedLength(Encoding.UTF8.GetByteCount(sealedJson), recipientDevices);
    }

    /// <summary>
    /// Decrypts a delivery addressed to this device and checks that the signed route (id, sender,
    /// sender device, recipient) matches what the relay stamped. The signature is checked separately
    /// with <see cref="Verify"/> once the caller has resolved the sender device's trusted key.
    /// </summary>
    public static (MessageV2OpenError Error, MessageV2Unsealed? Unsealed) Unseal(
        MessageV2Delivery delivery,
        string myHandle,
        string myPrivateKeyB64,
        string myPublicKeyB64)
    {
        ArgumentNullException.ThrowIfNull(delivery);
        var me = MessagesV2Protocol.NormalizeHandle(myHandle);
        if (me.Length == 0 || !string.Equals(MessagesV2Protocol.NormalizeHandle(delivery.ToHandle), me, StringComparison.Ordinal))
            return (MessageV2OpenError.NotForThisAccount, null);
        var (error, unsealed) = Open(delivery.Ciphertext, myPrivateKeyB64, myPublicKeyB64);
        if (unsealed is null) return (error, null);

        var payload = unsealed.Payload;
        var routeMatches = string.Equals(payload.Id, delivery.Id, StringComparison.Ordinal)
            && string.Equals(MessagesV2Protocol.NormalizeHandle(payload.From), MessagesV2Protocol.NormalizeHandle(delivery.FromHandle), StringComparison.Ordinal)
            && string.Equals(payload.FromDevice, delivery.FromDevice, StringComparison.Ordinal)
            && string.Equals(MessagesV2Protocol.NormalizeHandle(payload.To), me, StringComparison.Ordinal);
        return routeMatches ? (MessageV2OpenError.None, unsealed) : (MessageV2OpenError.RouteMismatch, null);
    }

    /// <summary>
    /// Opens the ciphertext of a visible push. Apple relays it, so there is no relay-stamped sender: the
    /// signed id and recipient must match, and <see cref="Verify"/> must pass with a trusted key of the signed sender.
    /// </summary>
    public static (MessageV2OpenError Error, MessageV2Unsealed? Unsealed) UnsealPushed(
        string ciphertext,
        string messageId,
        string myHandle,
        string myPrivateKeyB64,
        string myPublicKeyB64)
    {
        var me = MessagesV2Protocol.NormalizeHandle(myHandle);
        if (me.Length == 0) return (MessageV2OpenError.NotForThisAccount, null);
        var (error, unsealed) = Open(ciphertext, myPrivateKeyB64, myPublicKeyB64);
        if (unsealed is null) return (error, null);
        if (!string.Equals(MessagesV2Protocol.NormalizeHandle(unsealed.Payload.To), me, StringComparison.Ordinal))
            return (MessageV2OpenError.NotForThisAccount, null);
        return string.Equals(unsealed.Payload.Id, messageId, StringComparison.Ordinal)
            ? (MessageV2OpenError.None, unsealed)
            : (MessageV2OpenError.RouteMismatch, null);
    }

    private static (MessageV2OpenError Error, MessageV2Unsealed? Unsealed) Open(
        string? ciphertext, string myPrivateKeyB64, string myPublicKeyB64)
    {
        var decrypted = MessageCrypto.TryDecrypt(ciphertext, myPrivateKeyB64, myPublicKeyB64);
        if (decrypted.Outcome == MessageDecryptOutcome.MissingRecipientSlot) return (MessageV2OpenError.NoKeySlot, null);
        if (!decrypted.IsSuccess || decrypted.Plaintext is null) return (MessageV2OpenError.Undecryptable, null);

        MessageV2Sealed? sealedPayload;
        MessageV2Payload? payload;
        try
        {
            sealedPayload = JsonSerializer.Deserialize<MessageV2Sealed>(decrypted.Plaintext, Json);
            if (sealedPayload is null
                || string.IsNullOrEmpty(sealedPayload.Payload)
                || string.IsNullOrEmpty(sealedPayload.Signature))
                return (MessageV2OpenError.Malformed, null);
            payload = JsonSerializer.Deserialize<MessageV2Payload>(sealedPayload.Payload, Json);
        }
        catch (JsonException)
        {
            return (MessageV2OpenError.Malformed, null);
        }

        if (payload is null
            || string.IsNullOrWhiteSpace(payload.Kind)
            || string.IsNullOrWhiteSpace(payload.Id)
            || string.IsNullOrWhiteSpace(payload.From)
            || string.IsNullOrWhiteSpace(payload.FromDevice)
            || string.IsNullOrWhiteSpace(payload.To))
            return (MessageV2OpenError.Malformed, null);
        if (payload.V != MessagesV2Protocol.Version) return (MessageV2OpenError.UnsupportedVersion, null);
        return (MessageV2OpenError.None, new MessageV2Unsealed(payload, sealedPayload.Payload, sealedPayload.Signature));
    }

    /// <summary>True when <paramref name="senderPublicKeyB64"/> is the stamped sender device's key and signed the payload.</summary>
    public static bool Verify(MessageV2Unsealed unsealed, string? senderPublicKeyB64)
    {
        ArgumentNullException.ThrowIfNull(unsealed);
        return !string.IsNullOrWhiteSpace(senderPublicKeyB64)
               && string.Equals(DeviceProtocol.DeviceId(senderPublicKeyB64), unsealed.Payload.FromDevice, StringComparison.Ordinal)
               && MeshCrypto.Verify(senderPublicKeyB64, SignatureMessage(unsealed.PayloadText), unsealed.Signature);
    }
}

/// <summary>
/// Visible message pushes to iPhones. When one of the recipient's iPhones is offline, the relay sends it an
/// alert carrying the message still encrypted (only that phone's key slot) or, when that does not fit, a
/// reference to the inbox copy. The Mesh Notifications extension decrypts it on the phone; the alert text is
/// only what iOS shows if the extension cannot.
/// </summary>
public static class MessagePushProtocol
{
    public const string Type = "message";
    public const string FallbackBody = "New message";

    /// <summary>APNs refuses alert payloads over 4 KB.</summary>
    public const int MaxApnsPayloadBytes = 4096;
    public const string PeekRoute = "/messages/inbox/peek";
    public static readonly TimeSpan PeekLifetime = TimeSpan.FromMinutes(5);

    /// <summary>Stable per message and recipient device: a resent push replaces the first and alerts once.</summary>
    public static string WakeId(string toHandle, string toDevice, string fromHandle, string messageId)
        => NotificationPreviewProtocol.Hash(string.Join('\0', "message-v2", MessagesV2Protocol.NormalizeHandle(toHandle),
            toDevice, MessagesV2Protocol.NormalizeHandle(fromHandle), messageId));

    /// <summary>The app's notification id for a message, so the app and the extension alert once between them.</summary>
    public static string StableId(string messageId) => "message:" + messageId;

    /// <summary>An inbox item's key: opaque, so the push does not tell Apple who sent the message.</summary>
    public static string InboxRef(string fromHandle, string messageId)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(fromHandle + "|" + messageId)))[..40].ToLowerInvariant();

    public static bool IsInboxRef(string? value)
        => value is { Length: 40 } && value.All(static c => c is >= '0' and <= '9' or >= 'a' and <= 'f');

    public static InboxPeekRequest CreatePeek(string handle, string publicKey, string privateKey, string inboxRef, DateTimeOffset now)
    {
        var request = new InboxPeekRequest(MessagesV2Protocol.NormalizeHandle(handle), publicKey, inboxRef, now.ToUnixTimeMilliseconds(), "");
        return request with { Signature = MeshCrypto.Sign(privateKey, PeekCanonical(request)) };
    }

    public static bool IsValidPeek(InboxPeekRequest? request, DateTimeOffset now)
    {
        if (request is null || !MessagesV2Protocol.IsValidId(request.Handle)
            || request.PublicKey is not { Length: > 0 and <= 256 } || !IsInboxRef(request.Ref)
            || request.Signature is not { Length: > 0 and <= 256 })
            return false;
        var window = (long)PeekLifetime.TotalMilliseconds;
        var nowMs = now.ToUnixTimeMilliseconds();
        return request.SentAtUnixMs >= nowMs - window && request.SentAtUnixMs <= nowMs + window
               && MeshCrypto.Verify(request.PublicKey, PeekCanonical(request), request.Signature);
    }

    private static string PeekCanonical(InboxPeekRequest request)
        => $"mesh-inbox-peek|{MessagesV2Protocol.NormalizeHandle(request.Handle)}|{request.PublicKey}|{request.Ref}|{request.SentAtUnixMs}";
}

/// <summary>
/// An account's trust chain (<see cref="AccountTrust"/>), served publicly by the relay. <see cref="Adopted"/> is
/// false while no device has appended to it, when the chain is only the genesis the account was registered with.
/// </summary>
public sealed record AccountChainResponse(string Handle, IReadOnlyList<CustodyEntry> Entries, bool Adopted = true);

/// <summary>
/// Appends one entry to an account's chain. A new genesis replaces the chain while it is not adopted, when none
/// of its signed devices is still listed, or with <see cref="RecoverySignature"/> over <see cref="AccountTrust.RootProofMessage"/>.
/// </summary>
public sealed record AccountChainAppendRequest(CustodyEntry Entry, string? RecoverySignature = null);

/// <summary>Reads one inbox item addressed to the signing device without collecting it.</summary>
public sealed record InboxPeekRequest(string Handle, string PublicKey, string Ref, long SentAtUnixMs, string Signature);

/// <summary>Relay admin center calls. Admins are configured with MESH_RELAY_ADMINS and use their authenticated hub connection.</summary>
public static class RelayAdminProtocol
{
    public const string Status = "AdminStatus";
    public const string ListAccounts = "AdminListAccounts";
    public const string SetInbox = "AdminSetInbox";
    public const string Audit = "AdminAudit";
    public const int MaxPageSize = 100;
    public const int MaxAuditEntries = 200;

    /// <summary>Cosmos DB serverless price per million request units (North Europe).</summary>
    public const double DefaultCostPerMillionRequestUnits = 0.283;

    /// <summary>SHA-256 hex of an account's recovery public key. Pins an admin entry to one account.</summary>
    public static string RecoveryFingerprint(string recoveryPublicKey)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(recoveryPublicKey))).ToLowerInvariant();

    public static double EstimatedCostUsd(double requestUnits, double costPerMillion)
        => Math.Round(requestUnits / 1_000_000d * costPerMillion, 6);
}

public sealed record RelayAdminStatus(
    bool IsAdmin,
    string? RecoveryFingerprint,
    bool InboxEnabled,
    double CostPerMillionRequestUnits,
    int InboxTtlHours = 72);

public sealed record RelayAdminAccount(
    string Handle,
    string? DisplayName,
    DateTimeOffset RegisteredAt,
    int Devices,
    bool InboxEnabled,
    int WaitingMessages,
    long WaitingBytes,
    string Month,
    long InboxWrites,
    long InboxReads,
    long InboxDeletes,
    long BytesWritten,
    double RequestUnits,
    double EstimatedCostUsd);

public sealed record RelayAdminAccountPage(IReadOnlyList<RelayAdminAccount> Accounts, string? NextCursor);

public sealed record RelayAdminSetInboxResult(bool Ok, string? Error, RelayAdminAccount? Account);

public sealed record RelayAdminAuditEntry(
    string Id,
    DateTimeOffset At,
    string Admin,
    string AdminDevice,
    string Action,
    string Target,
    string Before,
    string After);

/// <summary>
/// A REST request only the account owner may make (for example its device directory). The device
/// signs the purpose, handle and current time; the relay accepts it for a few minutes.
/// </summary>
public static class OwnerRequestProtocol
{
    public const string DevicesPurpose = "devices";
    public const string KeyHeader = "X-Mesh-Device-Key";
    public const string TimeHeader = "X-Mesh-Request-Time";
    public const string SignatureHeader = "X-Mesh-Signature";
    public static readonly TimeSpan MaxSkew = TimeSpan.FromMinutes(5);

    public static string Message(string purpose, string handle, long unixMs)
        => $"mesh-owner-request|{purpose}|{MessagesV2Protocol.NormalizeHandle(handle)}|{unixMs}";
}
