using System.Collections.Generic;
using System.IO;
using KeePassXC.Kdbx;

namespace KeePassXC.Kdbx.Tests;

internal static class Helpers
{

    // Synthetic functional fixtures only. Never use these settings for real credentials.
    // Exercise the same Argon2id serialization/derivation path without production work factors.
    internal static KdbxSettings FunctionalSettings(CipherAlgorithm cipher = CipherAlgorithm.ChaCha20) => new()
    {
        Cipher = cipher,
        Kdf = new Argon2Kdf(new byte[32], 2, 1024, 2, Argon2Type.Id)
    };

    // Path to test resource files
    public static string Rsc(string name) =>
        Path.Combine(AppContext.BaseDirectory, "rsc", name);

    // Recursively collect all entries from a group
    public static void CollectEntries(Group group, List<Entry> all)
    {
        all.AddRange(group.Entries);
        foreach (var sub in group.Groups)
            CollectEntries(sub, all);
    }
}
