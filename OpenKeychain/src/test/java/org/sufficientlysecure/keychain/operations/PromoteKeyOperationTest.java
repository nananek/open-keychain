/*
 * Copyright (C) 2014 Vincent Breitmoser <v.breitmoser@mugenguild.com>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package org.sufficientlysecure.keychain.operations;


import java.io.PrintStream;
import java.security.Security;
import java.util.Arrays;
import java.util.Iterator;

import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.util.encoders.Hex;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.robolectric.shadows.ShadowLog;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.model.UnifiedKeyInfo;
import org.sufficientlysecure.keychain.operations.results.PgpEditKeyResult;
import org.sufficientlysecure.keychain.operations.results.PromoteKeyResult;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey.SecretKeyType;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKeyRing;
import org.sufficientlysecure.keychain.pgp.PgpKeyOperation;
import org.sufficientlysecure.keychain.pgp.UncachedKeyRing;
import org.sufficientlysecure.keychain.pgp.UncachedPublicKey;
import org.sufficientlysecure.keychain.daos.KeyWritableRepository;
import org.sufficientlysecure.keychain.service.ChangeUnlockParcel;
import org.sufficientlysecure.keychain.service.PromoteKeyringParcel;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel.Algorithm;
import org.sufficientlysecure.keychain.service.SaveKeyringParcel.SubkeyAdd;
import org.sufficientlysecure.keychain.support.KeyringTestingHelper;
import org.sufficientlysecure.keychain.util.Passphrase;
import org.sufficientlysecure.keychain.util.TestingUtils;

@RunWith(KeychainTestRunner.class)
public class PromoteKeyOperationTest {

    static UncachedKeyRing mStaticRing;
    static Passphrase mKeyPhrase1 = TestingUtils.testPassphrase1;

    static PrintStream oldShadowStream;

    @BeforeClass
    public static void setUpOnce() throws Exception {
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
        oldShadowStream = ShadowLog.stream;
        // ShadowLog.stream = System.out;

        PgpKeyOperation op = new PgpKeyOperation(null);

        {
            SaveKeyringParcel.Builder builder = SaveKeyringParcel.buildNewKeyringParcel();
            builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                    Algorithm.ECDSA, 0, SaveKeyringParcel.Curve.NIST_P256, KeyFlags.CERTIFY_OTHER, 0L));
            builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                    Algorithm.ECDSA, 0, SaveKeyringParcel.Curve.NIST_P256, KeyFlags.SIGN_DATA, 0L));
            builder.addSubkeyAdd(SubkeyAdd.createSubkeyAdd(
                    Algorithm.ECDH, 0, SaveKeyringParcel.Curve.NIST_P256, KeyFlags.ENCRYPT_COMMS, 0L));
            builder.addUserId("derp");
            builder.setNewUnlock(ChangeUnlockParcel.createUnLockParcelForNewKey(mKeyPhrase1));

            PgpEditKeyResult result = op.createSecretKeyRing(builder.build());
            Assert.assertTrue("initial test key creation must succeed", result.success());
            Assert.assertNotNull("initial test key creation must succeed", result.getRing());

            mStaticRing = result.getRing();
        }

    }

    @Before
    public void setUp() throws Exception {
        KeyWritableRepository databaseInteractor =
                KeyWritableRepository.create(RuntimeEnvironment.getApplication());

        // don't log verbosely here, we're not here to test imports
        ShadowLog.stream = oldShadowStream;

        databaseInteractor.savePublicKeyRing(mStaticRing.extractPublicKeyRing(), null);

        // ok NOW log verbosely!
        ShadowLog.stream = System.out;
    }

    @Test
    public void testPromote() throws Exception {
        KeyWritableRepository keyRepository = KeyWritableRepository.create(RuntimeEnvironment.getApplication());
        PromoteKeyOperation op = new PromoteKeyOperation(RuntimeEnvironment.getApplication(),
                keyRepository, null, null);

        PromoteKeyResult result = op.execute(
                PromoteKeyringParcel.createPromoteKeyringParcel(mStaticRing.getMasterKeyId(), null, null), null);

        Assert.assertTrue("promotion must succeed", result.success());

        {
            UnifiedKeyInfo unifiedKeyInfo = keyRepository.getUnifiedKeyInfo(mStaticRing.getMasterKeyId());
            Assert.assertTrue("key must have a secret now", unifiedKeyInfo.has_any_secret());

            Iterator<UncachedPublicKey> it = mStaticRing.getPublicKeys();
            while (it.hasNext()) {
                long keyId = it.next().getKeyId();
                Assert.assertEquals("all subkeys must be gnu dummy",
                        SecretKeyType.GNU_DUMMY, keyRepository.getSecretKeyType(keyId));
            }
        }

    }

    @Test
    public void testPromoteDivert() throws Exception {
        PromoteKeyOperation op = new PromoteKeyOperation(RuntimeEnvironment.getApplication(),
                KeyWritableRepository.create(RuntimeEnvironment.getApplication()), null, null);

        byte[] aid = Hex.decode("D2760001240102000000012345670000");

        PromoteKeyResult result = op.execute(
                PromoteKeyringParcel.createPromoteKeyringParcel(mStaticRing.getMasterKeyId(), aid, null), null);

        Assert.assertTrue("promotion must succeed", result.success());

        {
            CanonicalizedSecretKeyRing ring = KeyWritableRepository.create(RuntimeEnvironment.getApplication())
                    .getCanonicalizedSecretKeyRing(mStaticRing.getMasterKeyId());

            for (CanonicalizedSecretKey key : ring.secretKeyIterator()) {
                Assert.assertEquals("all subkeys must be divert-to-card",
                        SecretKeyType.DIVERT_TO_CARD, key.getSecretKeyTypeSuperExpensive());
                Assert.assertArrayEquals("all subkeys must have correct iv",
                        aid, key.getIv());
            }

        }
    }

    @Test
    public void testPromoteDivertSpecific() throws Exception {
        PromoteKeyOperation op = new PromoteKeyOperation(RuntimeEnvironment.getApplication(),
                KeyWritableRepository.create(RuntimeEnvironment.getApplication()), null, null);

        byte[] aid = Hex.decode("D2760001240102000000012345670000");

        // only promote the first, rest stays dummy
        long keyId = KeyringTestingHelper.getSubkeyId(mStaticRing, 1);

        PromoteKeyResult result = op.execute(
                PromoteKeyringParcel.createPromoteKeyringParcel(mStaticRing.getMasterKeyId(), aid,
                        Arrays.asList(mStaticRing.getPublicKey(keyId).getFingerprint())), null);

        Assert.assertTrue("promotion must succeed", result.success());

        {
            CanonicalizedSecretKeyRing ring = KeyWritableRepository.create(RuntimeEnvironment.getApplication())
                    .getCanonicalizedSecretKeyRing(mStaticRing.getMasterKeyId());

            for (CanonicalizedSecretKey key : ring.secretKeyIterator()) {
                if (key.getKeyId() == keyId) {
                    Assert.assertEquals("subkey must be divert-to-card",
                            SecretKeyType.DIVERT_TO_CARD, key.getSecretKeyTypeSuperExpensive());
                    Assert.assertArrayEquals("subkey must have correct iv",
                            aid, key.getIv());
                } else {
                    Assert.assertEquals("some subkeys must be gnu dummy",
                            SecretKeyType.GNU_DUMMY, key.getSecretKeyTypeSuperExpensive());
                }
            }

        }
    }

    @Test
    public void testPromoteDivertUnionPreservesExistingCard() throws Exception {
        KeyWritableRepository keyRepository =
                KeyWritableRepository.create(RuntimeEnvironment.getApplication());
        PromoteKeyOperation op = new PromoteKeyOperation(RuntimeEnvironment.getApplication(),
                keyRepository, null, null);

        byte[] aidFirst = Hex.decode("D2760001240102000000012345670000");
        byte[] aidSecond = Hex.decode("D2760001240102000000012345670001");
        long firstKeyId = KeyringTestingHelper.getSubkeyId(mStaticRing, 1);
        long secondKeyId = KeyringTestingHelper.getSubkeyId(mStaticRing, 2);

        PromoteKeyResult firstResult = op.execute(
                PromoteKeyringParcel.createPromoteKeyringParcel(mStaticRing.getMasterKeyId(), aidFirst,
                        Arrays.asList(mStaticRing.getPublicKey(firstKeyId).getFingerprint())), null);
        Assert.assertTrue("first promotion must succeed", firstResult.success());

        PromoteKeyResult secondResult = op.execute(
                PromoteKeyringParcel.createPromoteKeyringParcel(mStaticRing.getMasterKeyId(), aidSecond,
                        Arrays.asList(mStaticRing.getPublicKey(secondKeyId).getFingerprint())), null);
        Assert.assertTrue("second promotion must succeed", secondResult.success());

        CanonicalizedSecretKeyRing ring =
                keyRepository.getCanonicalizedSecretKeyRing(mStaticRing.getMasterKeyId());
        for (CanonicalizedSecretKey key : ring.secretKeyIterator()) {
            if (key.getKeyId() == firstKeyId) {
                Assert.assertEquals("existing card subkey must remain divert-to-card",
                        SecretKeyType.DIVERT_TO_CARD, key.getSecretKeyTypeSuperExpensive());
                Assert.assertArrayEquals("existing card serial must be preserved",
                        aidFirst, key.getIv());
            } else if (key.getKeyId() == secondKeyId) {
                Assert.assertEquals("second card subkey must be divert-to-card",
                        SecretKeyType.DIVERT_TO_CARD, key.getSecretKeyTypeSuperExpensive());
                Assert.assertArrayEquals("second card serial must be stored",
                        aidSecond, key.getIv());
            } else {
                Assert.assertEquals("unselected subkey must remain gnu dummy",
                        SecretKeyType.GNU_DUMMY, key.getSecretKeyTypeSuperExpensive());
            }
        }
    }

    @Test
    public void testPromoteDivertSameSubkeyUpdatesCardSerial() throws Exception {
        KeyWritableRepository keyRepository =
                KeyWritableRepository.create(RuntimeEnvironment.getApplication());
        PromoteKeyOperation op = new PromoteKeyOperation(RuntimeEnvironment.getApplication(),
                keyRepository, null, null);

        byte[] aidFirst = Hex.decode("D2760001240102000000012345670000");
        byte[] aidSecond = Hex.decode("D2760001240102000000012345670001");
        long keyId = KeyringTestingHelper.getSubkeyId(mStaticRing, 1);
        byte[] fingerprint = mStaticRing.getPublicKey(keyId).getFingerprint();

        PromoteKeyResult firstResult = op.execute(
                PromoteKeyringParcel.createPromoteKeyringParcel(mStaticRing.getMasterKeyId(), aidFirst,
                        Arrays.asList(fingerprint)), null);
        Assert.assertTrue("first promotion must succeed", firstResult.success());

        PromoteKeyResult secondResult = op.execute(
                PromoteKeyringParcel.createPromoteKeyringParcel(mStaticRing.getMasterKeyId(), aidSecond,
                        Arrays.asList(fingerprint)), null);
        Assert.assertTrue("second promotion must succeed", secondResult.success());

        CanonicalizedSecretKeyRing ring =
                keyRepository.getCanonicalizedSecretKeyRing(mStaticRing.getMasterKeyId());
        CanonicalizedSecretKey key = ring.getSecretKey(keyId);
        Assert.assertEquals("subkey must stay divert-to-card",
                SecretKeyType.DIVERT_TO_CARD, key.getSecretKeyTypeSuperExpensive());
        Assert.assertArrayEquals("new card serial must replace the old serial",
                aidSecond, key.getIv());
    }

}
