using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Tuf.Serialization;

namespace Tuf.Tests;

[TestClass]
public class TufSignatureVerificationTests
{
    private static byte[] LoadFixture(string name)
    {
        var path = Path.Combine("Fixtures", name);
        return File.ReadAllBytes(path);
    }

    [TestMethod]
    public void VerifyThreshold_SigstoreRoot_ThresholdMet()
    {
        // Parse the real Sigstore root.json and verify its own signatures
        var json = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(json);

        // Verify the real root using the threshold and key set declared by that root.
        var rootRole = root.Signed.Roles["root"];

        var result = TufMetadataVerifier.VerifyThreshold(
            root.Signatures,
            root.SignedBytes,
            rootRole,
            root.Signed.Keys);

        Assert.IsTrue(result, "Root metadata should pass threshold verification with real Sigstore signatures.");
    }

    [TestMethod]
    public void VerifyThreshold_SigstoreTimestamp_ThresholdMet()
    {
        // First parse root to get keys and roles
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        // Parse timestamp
        var tsJson = LoadFixture("timestamp.json");
        var timestamp = TufMetadataParser.ParseTimestamp(tsJson);

        var timestampRole = root.Signed.Roles["timestamp"];

        var result = TufMetadataVerifier.VerifyThreshold(
            timestamp.Signatures,
            timestamp.SignedBytes,
            timestampRole,
            root.Signed.Keys);

        Assert.IsTrue(result, "Timestamp should pass threshold verification.");
    }

    [TestMethod]
    public void VerifyThreshold_SigstoreSnapshot_ThresholdMet()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        var snapJson = LoadFixture("snapshot.json");
        var snapshot = TufMetadataParser.ParseSnapshot(snapJson);

        var snapshotRole = root.Signed.Roles["snapshot"];

        var result = TufMetadataVerifier.VerifyThreshold(
            snapshot.Signatures,
            snapshot.SignedBytes,
            snapshotRole,
            root.Signed.Keys);

        Assert.IsTrue(result, "Snapshot should pass threshold verification.");
    }

    [TestMethod]
    public void VerifyThreshold_SigstoreTargets_ThresholdMet()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        var targetsJson = LoadFixture("targets.json");
        var targets = TufMetadataParser.ParseTargets(targetsJson);

        var targetsRole = root.Signed.Roles["targets"];

        var result = TufMetadataVerifier.VerifyThreshold(
            targets.Signatures,
            targets.SignedBytes,
            targetsRole,
            root.Signed.Keys);

        Assert.IsTrue(result, "Targets should pass threshold verification.");
    }

    [TestMethod]
    public void VerifyThreshold_EmptySignatures_Fails()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        var rootRole = root.Signed.Roles["root"];

        var result = TufMetadataVerifier.VerifyThreshold(
            [],
            root.SignedBytes,
            rootRole,
            root.Signed.Keys);

        Assert.IsFalse(result, "Empty signatures should not meet threshold.");
    }

    [TestMethod]
    public void VerifyThreshold_TamperedData_Fails()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        var rootRole = root.Signed.Roles["root"];

        // Tamper with the signed bytes
        var tamperedBytes = (byte[])root.SignedBytes.Clone();
        tamperedBytes[10] ^= 0xFF;

        var result = TufMetadataVerifier.VerifyThreshold(
            root.Signatures,
            tamperedBytes,
            rootRole,
            root.Signed.Keys);

        Assert.IsFalse(result, "Tampered data should not pass verification.");
    }

    [TestMethod]
    public void VerifyThreshold_BelowThreshold_Fails()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        // Raise threshold to 10 (impossibly high)
        var strictRole = new Tuf.Metadata.TufRole
        {
            KeyIds = root.Signed.Roles["root"].KeyIds,
            Threshold = 10
        };

        var result = TufMetadataVerifier.VerifyThreshold(
            root.Signatures,
            root.SignedBytes,
            strictRole,
            root.Signed.Keys);

        Assert.IsFalse(result, "Should fail when threshold is impossibly high.");
    }

    [TestMethod]
    public void VerifyThreshold_ZeroThreshold_Fails()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        var zeroRole = new Tuf.Metadata.TufRole
        {
            KeyIds = root.Signed.Roles["root"].KeyIds,
            Threshold = 0
        };

        var result = TufMetadataVerifier.VerifyThreshold(
            root.Signatures,
            root.SignedBytes,
            zeroRole,
            root.Signed.Keys);

        Assert.IsFalse(result, "Zero threshold should always fail.");
    }

    [TestMethod]
    public void VerifyThreshold_CorruptedSignature_Fails()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        // Replace all signatures with corrupted values
        var corruptedSigs = root.Signatures.Select(s => new Tuf.Metadata.TufSignature
        {
            KeyId = s.KeyId,
            Sig = string.IsNullOrEmpty(s.Sig) ? "" : "deadbeef" + s.Sig[8..]
        }).ToList();

        var rootRole = root.Signed.Roles["root"];

        var result = TufMetadataVerifier.VerifyThreshold(
            corruptedSigs,
            root.SignedBytes,
            rootRole,
            root.Signed.Keys);

        Assert.IsFalse(result, "Corrupted signatures should not pass verification.");
    }

    [TestMethod]
    public void VerifyThreshold_UnauthorizedKeys_Fails()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        // Create a role with no authorized key IDs
        var noKeysRole = new Tuf.Metadata.TufRole
        {
            KeyIds = ["nonexistent-key-id"],
            Threshold = 1
        };

        var result = TufMetadataVerifier.VerifyThreshold(
            root.Signatures,
            root.SignedBytes,
            noKeysRole,
            root.Signed.Keys);

        Assert.IsFalse(result, "Signatures from unauthorized keys should not count.");
    }

    [TestMethod]
    public void VerifyThreshold_DuplicateSignatureKeyIds_Fails()
    {
        var rootJson = LoadFixture("root.json");
        var root = TufMetadataParser.ParseRoot(rootJson);

        var signature = root.Signatures.First(signature => !string.IsNullOrEmpty(signature.Sig));
        var duplicateSignatures = new List<Tuf.Metadata.TufSignature> { signature, signature };
        var rootRole = new Tuf.Metadata.TufRole
        {
            KeyIds = [signature.KeyId],
            Threshold = 1
        };

        var result = TufMetadataVerifier.VerifyThreshold(
            duplicateSignatures,
            root.SignedBytes,
            rootRole,
            root.Signed.Keys);

        Assert.IsFalse(result, "Duplicate keyids in signatures should invalidate the metadata.");
    }

    [TestMethod]
    public void VerifyThreshold_Ed25519RawHexPublicKey_ThresholdMet()
    {
        var signingKey = new Ed25519PrivateKeyParameters(new byte[Ed25519PrivateKeyParameters.KeySize]);
        var data = "hello tuf ed25519"u8.ToArray();
        var signature = new byte[Ed25519PrivateKeyParameters.SignatureSize];
        signingKey.Sign(Ed25519.Algorithm.Ed25519, null, data, signature);
        var rawPublicKey = signingKey.GeneratePublicKey().GetEncoded();

        var role = new Tuf.Metadata.TufRole
        {
            KeyIds = ["ed25519-key"],
            Threshold = 1
        };

        var keys = new Dictionary<string, Tuf.Metadata.TufKey>
        {
            ["ed25519-key"] = new()
            {
                KeyType = "ed25519",
                Scheme = "ed25519",
                KeyVal = new Dictionary<string, string>
                {
                    ["public"] = Convert.ToHexString(rawPublicKey).ToLowerInvariant()
                }
            }
        };

        var signatures = new List<Tuf.Metadata.TufSignature>
        {
            new()
            {
                KeyId = "ed25519-key",
                Sig = Convert.ToHexString(signature).ToLowerInvariant()
            }
        };

        var result = TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys);

        Assert.IsTrue(result, "Ed25519 raw-hex public keys should verify successfully.");
    }

    [TestMethod]
    [DataRow("1.3.101.112", false)]
    [DataRow("1.3.101.112", true)]
    [DataRow("1.3.6.1.4.1.11591.15.1", false)]
    public void VerifyThreshold_Ed25519PemPublicKey_Rfc8032Vector_ThresholdMet(string oid, bool nullParameters)
    {
        var publicKey = Convert.FromHexString(
            "D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511A");
        var signature = Convert.FromHexString(
            "E5564300C360AC729086E2CC806E828A84877F1EB8E5D974D873E06522490155" +
            "5FB8821590A33BACC61E39701CF9B46BD25BF5F0595BBE24655141438E7A100B");
        var algorithm = new AlgorithmIdentifier(new DerObjectIdentifier(oid), nullParameters ? DerNull.Instance : null);
        var pem = ToPublicKeyPem(new SubjectPublicKeyInfo(algorithm, publicKey).GetDerEncoded());

        var role = new Tuf.Metadata.TufRole
        {
            KeyIds = ["ed25519-key"],
            Threshold = 1
        };
        var keys = new Dictionary<string, Tuf.Metadata.TufKey>
        {
            ["ed25519-key"] = new()
            {
                KeyType = "ed25519",
                Scheme = "ed25519",
                KeyVal = new Dictionary<string, string> { ["public"] = pem }
            }
        };
        var signatures = new List<Tuf.Metadata.TufSignature>
        {
            new()
            {
                KeyId = "ed25519-key",
                Sig = Convert.ToHexString(signature).ToLowerInvariant()
            }
        };

        var result = TufMetadataVerifier.VerifyThreshold(signatures, [], role, keys);

        Assert.IsTrue(result, "Ed25519 SPKI PEM public keys should verify successfully.");
    }

    [TestMethod]
    [DataRow("ml-dsa-44/1")]
    [DataRow("ml-dsa-65/1")]
    [DataRow("ml-dsa-87/1")]
    public void VerifyThreshold_MlDsaTap21Signature_ThresholdMet(string scheme)
    {
        var parameters = scheme switch
        {
            "ml-dsa-44/1" => MLDsaParameters.ml_dsa_44,
            "ml-dsa-65/1" => MLDsaParameters.ml_dsa_65,
            "ml-dsa-87/1" => MLDsaParameters.ml_dsa_87,
            _ => throw new ArgumentOutOfRangeException(nameof(scheme))
        };

        var keyPairGenerator = new MLDsaKeyPairGenerator();
        keyPairGenerator.Init(new MLDsaKeyGenerationParameters(new SecureRandom(), parameters));
        var keyPair = keyPairGenerator.GenerateKeyPair();
        var publicKey = (MLDsaPublicKeyParameters)keyPair.Public;

        var data = "canonical TUF metadata"u8.ToArray();
        var digest = System.Security.Cryptography.SHA512.HashData(data);
        var tap21Message = new byte[4 + digest.Length];
        tap21Message[0] = (byte)'t';
        tap21Message[1] = (byte)'u';
        tap21Message[2] = (byte)'f';
        tap21Message[3] = 0x01;
        digest.CopyTo(tap21Message, 4);

        var signer = new MLDsaSigner(parameters, deterministic: true);
        signer.Init(forSigning: true, keyPair.Private);
        signer.BlockUpdate(tap21Message, 0, tap21Message.Length);
        var signature = signer.GenerateSignature();

        var publicKeyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(publicKey);
        var publicKeyPem = ToPublicKeyPem(publicKeyInfo.GetDerEncoded());
        var role = new Tuf.Metadata.TufRole
        {
            KeyIds = ["ml-dsa-key"],
            Threshold = 1
        };
        var keys = new Dictionary<string, Tuf.Metadata.TufKey>
        {
            ["ml-dsa-key"] = new()
            {
                KeyType = "ml-dsa",
                Scheme = scheme,
                KeyVal = new Dictionary<string, string> { ["public"] = publicKeyPem }
            }
        };
        var signatures = new List<Tuf.Metadata.TufSignature>
        {
            new()
            {
                KeyId = "ml-dsa-key",
                Sig = Convert.ToHexString(signature)
            }
        };

        Assert.IsTrue(
            TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            $"{scheme} TUF signatures should verify.");

        data[0] ^= 0x01;
        Assert.IsFalse(
            TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            $"{scheme} signatures should not verify after the signed data changes.");
        data[0] ^= 0x01;

        var validKey = keys["ml-dsa-key"];
        var rawKey = publicKey.GetEncoded();
        var derWrapped = new DerOctetString(rawKey).GetDerEncoded();
        var midpoint = rawKey.Length / 2;
        var berWrapped = new BerOctetString(
            [new DerOctetString(rawKey[..midpoint]), new DerOctetString(rawKey[midpoint..])])
            .GetEncoded(Asn1Encodable.Ber);

        void SetPublicKey(AlgorithmIdentifier algorithm, DerBitString bits)
        {
            keys["ml-dsa-key"] = new Tuf.Metadata.TufKey
            {
                KeyType = validKey.KeyType,
                Scheme = validKey.Scheme,
                KeyVal = new Dictionary<string, string>
                {
                    ["public"] = ToPublicKeyPem(new SubjectPublicKeyInfo(algorithm, bits).GetDerEncoded())
                }
            };
        }

        SetPublicKey(publicKeyInfo.Algorithm, new DerBitString(derWrapped));
        Assert.IsTrue(TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "Legacy DER OCTET STRING keys should verify.");

        SetPublicKey(publicKeyInfo.Algorithm, new DerBitString(berWrapped));
        Assert.IsTrue(TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "Legacy constructed BER OCTET STRING keys should verify.");

        SetPublicKey(publicKeyInfo.Algorithm, new DerBitString([.. derWrapped, 0]));
        Assert.IsFalse(TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "Trailing bytes after a legacy key encoding must be rejected.");

        SetPublicKey(publicKeyInfo.Algorithm, new DerBitString(rawKey, 1));
        Assert.IsFalse(TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "A public-key BIT STRING with padding must be rejected.");

        SetPublicKey(publicKeyInfo.Algorithm, new DerBitString(rawKey[..^1]));
        Assert.IsFalse(TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "A truncated public key must be rejected.");

        var wrongOid = scheme == "ml-dsa-44/1" ? NistObjectIdentifiers.id_ml_dsa_65 : NistObjectIdentifiers.id_ml_dsa_44;
        SetPublicKey(new AlgorithmIdentifier(wrongOid), new DerBitString(rawKey));
        Assert.IsFalse(TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "A public key labeled with another pure ML-DSA OID must be rejected.");

        var hashMlDsaOid = scheme switch
        {
            "ml-dsa-44/1" => "2.16.840.1.101.3.4.3.32",
            "ml-dsa-65/1" => "2.16.840.1.101.3.4.3.33",
            "ml-dsa-87/1" => "2.16.840.1.101.3.4.3.34",
            _ => throw new ArgumentOutOfRangeException(nameof(scheme))
        };
        SetPublicKey(new AlgorithmIdentifier(new DerObjectIdentifier(hashMlDsaOid)), new DerBitString(rawKey));
        Assert.IsFalse(
            TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "A HashML-DSA SPKI must not be accepted for a pure ML-DSA TUF scheme.");

        keys["ml-dsa-key"] = new Tuf.Metadata.TufKey
        {
            KeyType = "unsupported",
            Scheme = scheme,
            KeyVal = validKey.KeyVal
        };
        Assert.IsFalse(
            TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "An ML-DSA scheme must not be accepted with a different key type.");

        keys["ml-dsa-key"] = new Tuf.Metadata.TufKey
        {
            KeyType = validKey.KeyType,
            Scheme = scheme[..^1] + "2",
            KeyVal = validKey.KeyVal
        };
        Assert.IsFalse(
            TufMetadataVerifier.VerifyThreshold(signatures, data, role, keys),
            "Unsupported ML-DSA scheme versions must fail verification.");
    }

    [TestMethod]
    // Well-formed SPKI carrying an unrecognised algorithm OID (1.2.3.4).
    [DataRow("MCwwBwYDKgMEBQADIQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==")]
    // Structurally invalid DER.
    [DataRow("AQIDBA==")]
    // Ed25519 OID with a key that is not 32 bytes.
    [DataRow("MBIwBQYDK2VwAwkAAAAAAAAAAAA=")]
    public void VerifyThreshold_Ed25519MalformedPemPublicKey_ReturnsFalse(string base64Der)
    {
        var pem = $"-----BEGIN PUBLIC KEY-----\n{base64Der}\n-----END PUBLIC KEY-----";

        var result = VerifyWithEd25519PemKey(pem);

        Assert.IsFalse(result, "Malformed Ed25519 public keys must fail verification without throwing.");
    }

    [TestMethod]
    public void VerifyThreshold_Ed25519KeyTypeWithRsaPemPublicKey_ReturnsFalse()
    {
        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var pem = $"-----BEGIN PUBLIC KEY-----\n{Convert.ToBase64String(rsa.ExportSubjectPublicKeyInfo())}\n-----END PUBLIC KEY-----";

        var result = VerifyWithEd25519PemKey(pem);

        Assert.IsFalse(result, "A non-Ed25519 key must not satisfy an ed25519 key entry.");
    }

    private static bool VerifyWithEd25519PemKey(string pem)
    {
        var role = new Tuf.Metadata.TufRole
        {
            KeyIds = ["ed25519-key"],
            Threshold = 1
        };
        var keys = new Dictionary<string, Tuf.Metadata.TufKey>
        {
            ["ed25519-key"] = new()
            {
                KeyType = "ed25519",
                Scheme = "ed25519",
                KeyVal = new Dictionary<string, string> { ["public"] = pem }
            }
        };
        var signatures = new List<Tuf.Metadata.TufSignature>
        {
            new()
            {
                KeyId = "ed25519-key",
                Sig = new string('0', 128)
            }
        };

        return TufMetadataVerifier.VerifyThreshold(signatures, [], role, keys);
    }

    private static string ToPublicKeyPem(byte[] der) =>
        $"-----BEGIN PUBLIC KEY-----\n{Convert.ToBase64String(der)}\n-----END PUBLIC KEY-----";
}
