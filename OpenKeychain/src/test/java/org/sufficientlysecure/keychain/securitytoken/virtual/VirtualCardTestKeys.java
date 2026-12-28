package org.sufficientlysecure.keychain.securitytoken.virtual;

import java.io.IOException;
import java.util.Iterator;

import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.junit.Assert;
import org.sufficientlysecure.keychain.pgp.CanonicalizedKeyRing.VerificationStatus;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.pgp.PgpKeyOperation;
import org.sufficientlysecure.keychain.pgp.UncachedKeyRing;
import org.sufficientlysecure.keychain.operations.results.PgpEditKeyResult;
import org.sufficientlysecure.keychain.service.ChangeUnlockParcel;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel.Algorithm;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel.Curve;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel.SubkeyAdd;
import org.sufficientlysecure.keychain.util.Passphrase;

/** Test key material for virtual OpenPGP cards. */
public class VirtualCardTestKeys {

    public static final String KEY_PASSPHRASE = "virtual-card-test";

    public final UncachedKeyRing secretRing;
    public final UncachedKeyRing publicRing;
    public final long masterKeyId;
    public final PGPSecretKey masterKey;
    public final PGPSecretKey authEdDsaKey;
    public final PGPSecretKey authEcDsaKey;
    public final PGPSecretKey encryptEcdhKey;
    public final PGPSecretKey encryptRsaKey;
    public final byte[] authEdDsaFingerprint;
    public final byte[] authEcDsaFingerprint;
    public final long authEdDsaKeyId;
    public final long authEcDsaKeyId;

    public static VirtualCardTestKeys generateMain() throws Exception {
        PgpKeyOperation op = new PgpKeyOperation(null);
        SaveKeyringParcel.Builder builder = SaveKeyringParcel.buildNewKeyringParcel();
        builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                Algorithm.ECDSA, 0, Curve.NIST_P256, KeyFlags.CERTIFY_OTHER, 0L));
        builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                Algorithm.EDDSA, 0, null, KeyFlags.AUTHENTICATION, 0L));
        builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                Algorithm.ECDSA, 0, Curve.NIST_P256, KeyFlags.AUTHENTICATION, 0L));
        builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                Algorithm.ECDH, 0, Curve.NIST_P256, KeyFlags.ENCRYPT_COMMS, 0L));
        builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                Algorithm.RSA, 2048, null, KeyFlags.ENCRYPT_COMMS, 0L));
        builder.addUserId("Virtual Card Test <virtual@example.invalid>");
        builder.setNewUnlock(ChangeUnlockParcel.createUnLockParcelForNewKey(new Passphrase(KEY_PASSPHRASE)));

        PgpEditKeyResult result = op.createSecretKeyRing(builder.build());
        Assert.assertTrue("test key generation must succeed", result.success());
        return new VirtualCardTestKeys(result.getRing());
    }

    public static VirtualCardTestKeys generateOtherMaster() throws Exception {
        PgpKeyOperation op = new PgpKeyOperation(null);
        SaveKeyringParcel.Builder builder = SaveKeyringParcel.buildNewKeyringParcel();
        builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                Algorithm.ECDSA, 0, Curve.NIST_P256, KeyFlags.CERTIFY_OTHER, 0L));
        builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                Algorithm.ECDSA, 0, Curve.NIST_P256, KeyFlags.AUTHENTICATION, 0L));
        builder.addUserId("Other Virtual Card <other@example.invalid>");
        builder.setNewUnlock(ChangeUnlockParcel.createUnLockParcelForNewKey(new Passphrase(KEY_PASSPHRASE)));

        PgpEditKeyResult result = op.createSecretKeyRing(builder.build());
        Assert.assertTrue("other test key generation must succeed", result.success());
        return new VirtualCardTestKeys(result.getRing());
    }

    private VirtualCardTestKeys(UncachedKeyRing secretRing) throws IOException {
        this.secretRing = secretRing;
        this.publicRing = secretRing.extractPublicKeyRing();
        this.masterKeyId = secretRing.getMasterKeyId();

        CanonicalizedSecretKeyRing canonicalRing =
                new CanonicalizedSecretKeyRing(secretRing.getEncoded(), VerificationStatus.UNVERIFIED);

        PGPSecretKey master = null;
        PGPSecretKey authEdDsa = null;
        PGPSecretKey authEcDsa = null;
        PGPSecretKey encryptEcdh = null;
        PGPSecretKey encryptRsa = null;

        Iterator<CanonicalizedSecretKey> iterator = canonicalRing.secretKeyIterator().iterator();
        while (iterator.hasNext()) {
            CanonicalizedSecretKey key = iterator.next();
            PGPSecretKey pgpSecretKey = key.getUncached().getSecretKeyExternal();
            if (key.isMasterKey()) {
                master = pgpSecretKey;
                continue;
            }
            switch (key.getAlgorithm()) {
                case PublicKeyAlgorithmTags.EDDSA:
                    if (key.canAuthenticate()) {
                        authEdDsa = pgpSecretKey;
                    }
                    break;
                case PublicKeyAlgorithmTags.ECDSA:
                    if (key.canAuthenticate()) {
                        authEcDsa = pgpSecretKey;
                    }
                    break;
                case PublicKeyAlgorithmTags.ECDH:
                    if (key.canEncrypt()) {
                        encryptEcdh = pgpSecretKey;
                    }
                    break;
                case PublicKeyAlgorithmTags.RSA_GENERAL:
                case PublicKeyAlgorithmTags.RSA_ENCRYPT:
                    if (key.canEncrypt()) {
                        encryptRsa = pgpSecretKey;
                    }
                    break;
                default:
                    break;
            }
        }

        Assert.assertNotNull("master key missing in generated fixture", master);
        this.masterKey = master;
        this.authEdDsaKey = authEdDsa;
        this.authEcDsaKey = authEcDsa;
        this.encryptEcdhKey = encryptEcdh;
        this.encryptRsaKey = encryptRsa;
        this.authEdDsaFingerprint = authEdDsa != null ? authEdDsa.getPublicKey().getFingerprint() : null;
        this.authEcDsaFingerprint = authEcDsa != null ? authEcDsa.getPublicKey().getFingerprint() : null;
        this.authEdDsaKeyId = authEdDsa != null ? authEdDsa.getKeyID() : 0L;
        this.authEcDsaKeyId = authEcDsa != null ? authEcDsa.getKeyID() : 0L;
    }
}
