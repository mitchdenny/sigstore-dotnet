using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.EdEC;
using Org.BouncyCastle.Asn1.Gnu;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Tuf.Metadata;

namespace Tuf;

/// <summary>
/// Verifies cryptographic signatures on TUF metadata.
/// </summary>
public static class TufMetadataVerifier
{
    /// <summary>
    /// Verifies that the signed metadata meets the threshold requirement for the given role.
    /// </summary>
    /// <param name="signatures">The signatures from the metadata envelope.</param>
    /// <param name="signedBytes">The canonical JSON bytes of the "signed" portion.</param>
    /// <param name="role">The role definition containing authorized key IDs and threshold.</param>
    /// <param name="keys">The key definitions, keyed by key ID.</param>
    /// <returns>True if the threshold is met, false otherwise.</returns>
    public static bool VerifyThreshold(
        IReadOnlyList<TufSignature> signatures,
        byte[] signedBytes,
        TufRole role,
        IReadOnlyDictionary<string, TufKey> keys)
    {
        if (role.Threshold <= 0)
            return false;

        var seenKeyIds = new HashSet<string>();
        foreach (var sig in signatures)
        {
            if (!seenKeyIds.Add(sig.KeyId))
                return false;
        }

        var validKeyIds = new HashSet<string>();

        foreach (var sig in signatures)
        {

            // Only consider signatures from keys authorized for this role
            if (!role.KeyIds.Contains(sig.KeyId))
                continue;

            // Skip empty signatures
            if (string.IsNullOrEmpty(sig.Sig))
                continue;

            if (!keys.TryGetValue(sig.KeyId, out var key))
                continue;

            if (VerifySignature(signedBytes, sig.Sig, key))
            {
                validKeyIds.Add(sig.KeyId);
                if (validKeyIds.Count >= role.Threshold)
                    return true;
            }
        }

        return validKeyIds.Count >= role.Threshold;
    }

    /// <summary>
    /// Verifies a single signature against the signed data using the provided key.
    /// </summary>
    internal static bool VerifySignature(byte[] signedBytes, string hexSig, TufKey key)
    {
        try
        {
            var sigBytes = Convert.FromHexString(hexSig);
            var scheme = key.Scheme.ToLowerInvariant();
            var keyType = key.KeyType.ToLowerInvariant();

            if (!key.KeyVal.TryGetValue("public", out var publicKeyPem))
                return false;

            return scheme switch
            {
                "ml-dsa-44/1" when keyType == "ml-dsa" =>
                    VerifyMlDsa(signedBytes, sigBytes, publicKeyPem, MLDsaParameters.ml_dsa_44,
                        NistObjectIdentifiers.id_ml_dsa_44, 1312),
                "ml-dsa-65/1" when keyType == "ml-dsa" =>
                    VerifyMlDsa(signedBytes, sigBytes, publicKeyPem, MLDsaParameters.ml_dsa_65,
                        NistObjectIdentifiers.id_ml_dsa_65, 1952),
                "ml-dsa-87/1" when keyType == "ml-dsa" =>
                    VerifyMlDsa(signedBytes, sigBytes, publicKeyPem, MLDsaParameters.ml_dsa_87,
                        NistObjectIdentifiers.id_ml_dsa_87, 2592),
                "ecdsa-sha2-nistp256" => VerifyEcdsa(signedBytes, sigBytes, publicKeyPem, HashAlgorithmName.SHA256),
                "ecdsa-sha2-nistp384" => VerifyEcdsa(signedBytes, sigBytes, publicKeyPem, HashAlgorithmName.SHA384),
                "ed25519" => VerifyEd25519(signedBytes, sigBytes, publicKeyPem),
                "rsassa-pss-sha256" => VerifyRsaPss(signedBytes, sigBytes, publicKeyPem, HashAlgorithmName.SHA256),
                "rsassa-pss-sha384" => VerifyRsaPss(signedBytes, sigBytes, publicKeyPem, HashAlgorithmName.SHA384),
                "rsassa-pss-sha512" => VerifyRsaPss(signedBytes, sigBytes, publicKeyPem, HashAlgorithmName.SHA512),
                _ when keyType == "ecdsa" => VerifyEcdsa(signedBytes, sigBytes, publicKeyPem, HashAlgorithmName.SHA256),
                _ when keyType == "ed25519" => VerifyEd25519(signedBytes, sigBytes, publicKeyPem),
                _ when keyType == "rsa" => VerifyRsaPss(signedBytes, sigBytes, publicKeyPem, HashAlgorithmName.SHA256),
                _ => false
            };
        }
        catch
        {
            return false;
        }
    }

    private static bool VerifyMlDsa(
        byte[] data,
        byte[] signature,
        string publicKeyPem,
        MLDsaParameters parameters,
        DerObjectIdentifier expectedOid,
        int publicKeyLength)
    {
        var publicKeyInfo = DecodePublicKeyInfo(publicKeyPem);
        if (!expectedOid.Equals(publicKeyInfo.Algorithm.Algorithm) || publicKeyInfo.PublicKey.PadBits != 0)
        {
            return false;
        }

        var encoding = publicKeyInfo.PublicKey.GetOctets();
        // Older encoders wrapped the raw key in an ASN.1 OCTET STRING.
        if (encoding.Length > publicKeyLength &&
            Asn1Object.FromByteArray(encoding) is Asn1OctetString wrappedKey)
        {
            encoding = wrappedKey.GetOctets();
        }

        if (encoding.Length != publicKeyLength)
            return false;

        var publicKey = MLDsaPublicKeyParameters.FromEncoding(parameters, encoding);

        // TAP 21 v1 signs the "tuf" domain separator, version byte, and SHA-512
        // digest of canonical metadata using pure ML-DSA with an empty context.
        var digest = SHA512.HashData(data);
        var message = new byte[4 + digest.Length];
        message[0] = (byte)'t';
        message[1] = (byte)'u';
        message[2] = (byte)'f';
        message[3] = 0x01;
        digest.CopyTo(message, 4);

        var verifier = new MLDsaSigner(parameters, deterministic: true);
        verifier.Init(forSigning: false, publicKey);
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }

    private static bool VerifyEcdsa(byte[] data, byte[] signature, string pem, HashAlgorithmName hashAlgorithm)
    {
        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(pem);
        return ecdsa.VerifyData(data, signature, hashAlgorithm, DSASignatureFormat.Rfc3279DerSequence);
    }

    private static bool VerifyEd25519(byte[] data, byte[] signature, string publicKeyValue)
    {
        if (signature.Length != 64 || !TryDecodeEd25519PublicKey(publicKeyValue, out var publicKeyRaw))
            return false;

        try
        {
            var publicKey = new Ed25519PublicKeyParameters(publicKeyRaw);
            return publicKey.Verify(Ed25519.Algorithm.Ed25519, null, data, signature);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static bool VerifyRsaPss(byte[] data, byte[] signature, string pem, HashAlgorithmName hashAlgorithm)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        return rsa.VerifyData(data, signature, hashAlgorithm, RSASignaturePadding.Pss);
    }

    private static byte[] ExtractDerFromPem(byte[] pem)
    {
        var pemString = Encoding.ASCII.GetString(pem);
        var lines = pemString.Split('\n')
            .Where(l => !l.StartsWith("-----") && !string.IsNullOrWhiteSpace(l))
            .Select(l => l.Trim());
        var base64 = string.Join("", lines);
        return Convert.FromBase64String(base64);
    }

    private static SubjectPublicKeyInfo DecodePublicKeyInfo(string pem) =>
        SubjectPublicKeyInfo.GetInstance(ExtractDerFromPem(Encoding.ASCII.GetBytes(pem)));

    private static bool TryDecodeEd25519PublicKey(string publicKeyValue, out byte[] publicKeyRaw)
    {
        if (TryDecodeEd25519RawKey(publicKeyValue, out publicKeyRaw))
            return true;

        if (TryDecodeEd25519PemKey(publicKeyValue, out publicKeyRaw))
            return true;

        publicKeyRaw = [];
        return false;
    }

    private static bool TryDecodeEd25519RawKey(string publicKeyValue, out byte[] publicKeyRaw)
    {
        try
        {
            publicKeyRaw = Convert.FromHexString(publicKeyValue);
            return publicKeyRaw.Length == Ed25519PublicKeyParameters.KeySize;
        }
        catch (FormatException)
        {
            publicKeyRaw = [];
            return false;
        }
    }

    private static bool TryDecodeEd25519PemKey(string publicKeyValue, out byte[] publicKeyRaw)
    {
        try
        {
            var publicKeyInfo = DecodePublicKeyInfo(publicKeyValue);
            var oid = publicKeyInfo.Algorithm.Algorithm;
            if ((!EdECObjectIdentifiers.id_Ed25519.Equals(oid) && !GnuObjectIdentifiers.Ed25519.Equals(oid)) ||
                publicKeyInfo.PublicKey.PadBits != 0)
            {
                publicKeyRaw = [];
                return false;
            }

            publicKeyRaw = publicKeyInfo.PublicKey.GetOctets();
            return publicKeyRaw.Length == Ed25519PublicKeyParameters.KeySize;
        }
        catch (FormatException)
        {
            publicKeyRaw = [];
            return false;
        }
        catch (IOException)
        {
            publicKeyRaw = [];
            return false;
        }
        catch (ArgumentException)
        {
            publicKeyRaw = [];
            return false;
        }
    }
}
