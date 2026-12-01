namespace Mesh.Shared;

/// <summary>
/// Account-level trust for contacts. Each account keeps an append-only chain of signed device entries: a
/// genesis entry signed by the account's first device, then devices added, removed and recovery-key changes,
/// each signed by a device the chain already authorizes or by the account's recovery key. A contact trusts the
/// devices the chain authorizes and the relay still lists; a listed device the chain does not sign is ignored.
/// The chain is separate from the custody authority the relay checks at connect, which stays the genesis.
/// </summary>
public static class AccountTrust
{
    public const int MaxEntries = 512;

    public static string ChainPath(string handle) => $"/handles/{Uri.EscapeDataString(MessagesV2Protocol.NormalizeHandle(handle))}/custody";

    /// <summary>What the recovery key signs to start a new chain while signed devices are still listed.</summary>
    public static string RootProofMessage(string handle, string genesisHash)
        => $"mesh-account-root|{MessagesV2Protocol.NormalizeHandle(handle)}|{genesisHash}";

    public static AccountTrustState Evaluate(string handle, IReadOnlyList<CustodyEntry>? chain)
    {
        var account = MessagesV2Protocol.NormalizeHandle(handle);
        if (chain is null || chain.Count == 0) return AccountTrustState.Invalid("empty");
        if (chain.Count > MaxEntries) return AccountTrustState.Invalid("too_long");
        var structure = OnlineReplicationProtocol.ValidateCustodyChain(chain);
        if (structure != CustodyValidationResult.Valid) return AccountTrustState.Invalid(structure.ToString());

        var devices = new HashSet<string>(StringComparer.Ordinal);
        var ever = new HashSet<string>(StringComparer.Ordinal);
        string? recovery = null;
        foreach (var entry in chain)
        {
            if (!string.Equals(MessagesV2Protocol.NormalizeHandle(entry.Handle), account, StringComparison.Ordinal))
                return AccountTrustState.Invalid("handle");
            if (string.IsNullOrWhiteSpace(entry.SubjectDeviceKey) || string.IsNullOrWhiteSpace(entry.SignerKey))
                return AccountTrustState.Invalid("shape");
            var authorized = entry.Action == CustodyAction.Genesis
                ? string.Equals(entry.SignerKey, entry.SubjectDeviceKey, StringComparison.Ordinal)
                : devices.Contains(entry.SignerKey) || string.Equals(entry.SignerKey, recovery, StringComparison.Ordinal);
            if (!authorized) return AccountTrustState.Invalid("unauthorized_signer");
            if (!OnlineReplicationProtocol.VerifyCustodyEntry(entry, entry.SignerKey)) return AccountTrustState.Invalid("signature");
            switch (entry.Action)
            {
                case CustodyAction.Genesis:
                    devices.Add(entry.SubjectDeviceKey);
                    ever.Add(entry.SubjectDeviceKey);
                    recovery = string.IsNullOrWhiteSpace(entry.RecoveryPublicKey) ? null : entry.RecoveryPublicKey;
                    break;
                case CustodyAction.AddDevice:
                    devices.Add(entry.SubjectDeviceKey);
                    ever.Add(entry.SubjectDeviceKey);
                    break;
                case CustodyAction.RemoveDevice:
                    if (!OnlineReplicationProtocol.CanRemoveDevice(devices, entry.SubjectDeviceKey))
                        return AccountTrustState.Invalid("remove");
                    devices.Remove(entry.SubjectDeviceKey);
                    break;
                case CustodyAction.RekeyRecovery:
                    if (string.IsNullOrWhiteSpace(entry.RecoveryPublicKey)) return AccountTrustState.Invalid("rekey");
                    recovery = entry.RecoveryPublicKey;
                    break;
                default:
                    return AccountTrustState.Invalid("action");
            }
        }
        return new AccountTrustState(true, chain[0].EntryHash, devices, ever, recovery, chain[^1], null);
    }

    public static CustodyEntry Genesis(string handle, string deviceKey, string devicePrivateKey, string? recoveryKey, DateTimeOffset now)
        => OnlineReplicationProtocol.CreateCustodyEntry(MessagesV2Protocol.NormalizeHandle(handle), 0,
            OnlineReplicationProtocol.ZeroHash, CustodyAction.Genesis, deviceKey, recoveryKey,
            now.ToUnixTimeMilliseconds(), deviceKey, devicePrivateKey);

    public static CustodyEntry Next(
        CustodyEntry head, CustodyAction action, string subjectKey, string? recoveryKey,
        string signerKey, string signerPrivateKey, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(head);
        return OnlineReplicationProtocol.CreateCustodyEntry(head.Handle, head.Generation + 1, head.EntryHash, action,
            subjectKey, recoveryKey, now.ToUnixTimeMilliseconds(), signerKey, signerPrivateKey);
    }
}

/// <summary>The result of reading an account's trust chain.</summary>
public sealed record AccountTrustState(
    bool Valid,
    string? RootHash,
    IReadOnlySet<string> Devices,
    IReadOnlySet<string> EverAuthorized,
    string? RecoveryKey,
    CustodyEntry? Head,
    string? Error)
{
    public static AccountTrustState Invalid(string error)
        => new(false, null, new HashSet<string>(), new HashSet<string>(), null, null, error);
}

/// <summary>Which of a contact's devices to trust, and whether its account was set up again.</summary>
public sealed record ContactTrustDecision(IReadOnlyList<string> Trusted, bool Strict, bool Rebuilt, IReadOnlyList<string> Listed);

public static class ContactTrust
{
    /// <summary>
    /// Strict when the chain signs at least one device the relay lists: only those are trusted, and any other
    /// listed device is ignored. Otherwise the account has no usable chain (an older app, or its first device is
    /// gone) and the listed devices are trusted as before. The account counts as set up again only when nothing
    /// it trusted before appears in the chain's history (or, without a chain, among the listed devices).
    /// </summary>
    public static ContactTrustDecision Decide(
        IReadOnlyCollection<string> pinned, IReadOnlyCollection<string> listed, AccountTrustState chain)
    {
        ArgumentNullException.ThrowIfNull(pinned);
        ArgumentNullException.ThrowIfNull(listed);
        ArgumentNullException.ThrowIfNull(chain);
        var listedKeys = listed.Where(key => !string.IsNullOrWhiteSpace(key)).Distinct(StringComparer.Ordinal)
            .Order(StringComparer.Ordinal).ToArray();
        var signed = chain.Valid ? listedKeys.Where(chain.Devices.Contains).ToArray() : [];
        var strict = signed.Length > 0;
        var trusted = strict ? signed : listedKeys;
        if (pinned.Count == 0 || trusted.Length == 0) return new(trusted, strict, false, listedKeys);
        var known = strict ? chain.EverAuthorized : (IReadOnlySet<string>)listedKeys.ToHashSet(StringComparer.Ordinal);
        return new(trusted, strict, !pinned.Any(known.Contains), listedKeys);
    }
}