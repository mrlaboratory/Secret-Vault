using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace SecretVault.Core;

/// <summary>Argon2id cost. The defaults make each password guess use 256 MB of RAM.</summary>
public sealed record KdfParams(int MemoryKb = 256 * 1024, int Iterations = 3, int Parallelism = 4)
{
    // Limits stop a tampered key file from asking for absurd amounts of memory or time.
    public bool IsSane => MemoryKb is >= 8 * 1024 and <= 2 * 1024 * 1024
                          && Iterations is >= 1 and <= 50 && Parallelism is >= 1 and <= 16;
}

public static class Crypto
{
    public const int KeySize = 32, NonceSize = 12, TagSize = 16;

    public static byte[] DeriveFromPassword(string password, byte[] salt, KdfParams p)
    {
        var bytes = Encoding.UTF8.GetBytes(password.Normalize(NormalizationForm.FormC));
        try
        {
            var gen = new Argon2BytesGenerator();
            gen.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
                .WithVersion(Argon2Parameters.Version13)
                .WithSalt(salt).WithMemoryAsKB(p.MemoryKb)
                .WithIterations(p.Iterations).WithParallelism(p.Parallelism).Build());
            var key = new byte[KeySize];
            gen.GenerateBytes(bytes, key);
            return key;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    public static byte[] Hkdf(byte[] key, string purpose, byte[]? salt = null) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, key, KeySize, salt, Encoding.UTF8.GetBytes(purpose));

    /// <summary>AES-256-GCM with a random nonce. Result: nonce | ciphertext | tag.</summary>
    public static byte[] Seal(byte[] key, byte[] plain, byte[] aad)
    {
        var o = new byte[NonceSize + plain.Length + TagSize];
        RandomNumberGenerator.Fill(o.AsSpan(0, NonceSize));
        using var gcm = new AesGcm(key, TagSize);
        gcm.Encrypt(o.AsSpan(0, NonceSize), plain, o.AsSpan(NonceSize, plain.Length),
            o.AsSpan(NonceSize + plain.Length), aad);
        return o;
    }

    /// <summary>Throws <see cref="CryptographicException"/> on a wrong key or changed data.</summary>
    public static byte[] Unseal(byte[] key, byte[] data, byte[] aad)
    {
        if (data.Length < NonceSize + TagSize) throw new CryptographicException("Data is too short.");
        var plain = new byte[data.Length - NonceSize - TagSize];
        using var gcm = new AesGcm(key, TagSize);
        gcm.Decrypt(data.AsSpan(0, NonceSize), data.AsSpan(NonceSize, plain.Length),
            data.AsSpan(NonceSize + plain.Length), plain, aad);
        return plain;
    }
}

/// <summary>
/// Encrypts file contents in 1 MB chunks. Each blob has its own random key used exactly once, so the
/// nonce is the chunk number plus a "last chunk" flag. Reordered, swapped, cut or changed chunks fail.
/// </summary>
public static class BlobCrypto
{
    public const int ChunkSize = 1024 * 1024;

    static void Nonce(Span<byte> n, long index, bool last)
    {
        n.Clear();
        BinaryPrimitives.WriteInt64BigEndian(n, index);
        n[8] = last ? (byte)1 : (byte)0;
    }

    public static (long Size, byte[] Sha256) Encrypt(Stream input, Stream output, byte[] key, Guid id,
        Action<long>? progress = null, CancellationToken ct = default)
    {
        using var gcm = new AesGcm(key, Crypto.TagSize);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] cur = new byte[ChunkSize], next = new byte[ChunkSize], enc = new byte[ChunkSize + Crypto.TagSize];
        var aad = id.ToByteArray();
        Span<byte> nonce = stackalloc byte[Crypto.NonceSize];
        long total = 0;
        try
        {
            int n = input.ReadAtLeast(cur, ChunkSize, false);
            for (long i = 0; ; i++)
            {
                ct.ThrowIfCancellationRequested();
                int m = n == ChunkSize ? input.ReadAtLeast(next, ChunkSize, false) : 0;
                bool last = m == 0;
                Nonce(nonce, i, last);
                gcm.Encrypt(nonce, cur.AsSpan(0, n), enc.AsSpan(0, n), enc.AsSpan(n, Crypto.TagSize), aad);
                output.Write(enc, 0, n + Crypto.TagSize);
                sha.AppendData(cur, 0, n);
                total += n;
                progress?.Invoke(n);
                if (last) break;
                (cur, next) = (next, cur);
                n = m;
            }
            return (total, sha.GetHashAndReset());
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cur);
            CryptographicOperations.ZeroMemory(next);
        }
    }

    /// <returns>SHA-256 of the decrypted content.</returns>
    public static byte[] Decrypt(Stream input, Stream output, byte[] key, Guid id, long size,
        Action<long>? progress = null, CancellationToken ct = default)
    {
        long chunks = Math.Max(1, (size + ChunkSize - 1) / ChunkSize);
        if (input.Length != size + chunks * Crypto.TagSize)
            throw new CryptographicException("The encrypted file has the wrong length.");
        using var gcm = new AesGcm(key, Crypto.TagSize);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] enc = new byte[ChunkSize + Crypto.TagSize], plain = new byte[ChunkSize];
        var aad = id.ToByteArray();
        Span<byte> nonce = stackalloc byte[Crypto.NonceSize];
        try
        {
            for (long i = 0; i < chunks; i++)
            {
                ct.ThrowIfCancellationRequested();
                int n = (int)Math.Min(ChunkSize, size - i * ChunkSize);
                input.ReadExactly(enc, 0, n + Crypto.TagSize);
                Nonce(nonce, i, i == chunks - 1);
                gcm.Decrypt(nonce, enc.AsSpan(0, n), enc.AsSpan(n, Crypto.TagSize), plain.AsSpan(0, n), aad);
                output.Write(plain, 0, n);
                sha.AppendData(plain, 0, n);
                progress?.Invoke(n);
            }
            return sha.GetHashAndReset();
        }
        finally { CryptographicOperations.ZeroMemory(plain); }
    }
}

/// <summary>150-bit random recovery key, shown as six groups of five characters.</summary>
public static class RecoveryKey
{
    const string Alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no I, O, 0, 1

    public static string Generate()
    {
        var c = RandomNumberGenerator.GetItems<char>(Alphabet, 30);
        return string.Join("-", Enumerable.Range(0, 6).Select(i => new string(c, i * 5, 5)));
    }

    public static byte[] ToKey(string text, byte[] salt)
    {
        var clean = new string(text.ToUpperInvariant().Where(char.IsLetterOrDigit).ToArray());
        return Crypto.Hkdf(Encoding.UTF8.GetBytes(clean), "SecretVault/v1/recovery", salt);
    }
}
