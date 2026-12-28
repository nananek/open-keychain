package org.sufficientlysecure.keychain.securitytoken.virtual;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;

import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyConverter;
import org.bouncycastle.util.encoders.Hex;
import org.junit.After;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.sufficientlysecure.keychain.Constants;
import org.sufficientlysecure.keychain.KeychainTestRunner;
import org.sufficientlysecure.keychain.securitytoken.CommandApdu;
import org.sufficientlysecure.keychain.securitytoken.EcKeyFormat;
import org.sufficientlysecure.keychain.securitytoken.OpenPgpCapabilities;
import org.sufficientlysecure.keychain.securitytoken.ResponseApdu;
import org.sufficientlysecure.keychain.securitytoken.RsaKeyFormat;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenConnection;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenInfo;
import org.sufficientlysecure.keychain.securitytoken.operations.PsoDecryptTokenOp;
import org.sufficientlysecure.keychain.securitytoken.operations.SecurityTokenPsoSignTokenOp;
import org.sufficientlysecure.keychain.util.Passphrase;

import java.security.MessageDigest;
import java.security.Signature;
import java.security.Security;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

@RunWith(KeychainTestRunner.class)
public class VirtualOpenPgpCardTest {

    private static final String PIN = "123456";
    private static final byte[] AID_A = Hex.decode("D2760001240102000000012345670001");

    private static VirtualCardTestKeys keys;

    @BeforeClass
    public static void setUpOnce() throws Exception {
        Security.insertProviderAt(new BouncyCastleProvider(), 1);
        keys = VirtualCardTestKeys.generateMain();
    }

    @After
    public void tearDown() {
        SecurityTokenConnection.clearCachedConnections();
    }

    @Test
    public void readsCapabilitiesAndTokenInfoThroughSecurityTokenConnection() throws Exception {
        VirtualOpenPgpCard card = VirtualOpenPgpCard.builder()
                .withAid(AID_A)
                .withUserId("Virtual Card A")
                .withUrl("https://example.invalid/card-a")
                .withAuthKey(keys.authEdDsaKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .build();

        SecurityTokenConnection connection = SecurityTokenConnection.getInstanceForTransport(card, new Passphrase(PIN));
        connection.connectIfNecessary(RuntimeEnvironment.getApplication());

        OpenPgpCapabilities capabilities = connection.getOpenPgpCapabilities();
        assertArrayEquals(AID_A, capabilities.getAid());
        assertArrayEquals(keys.authEdDsaFingerprint, capabilities.getFingerprintAuth());
        assertTrue("auth key format must be EdDSA",
                capabilities.getAuthKeyFormat() instanceof EcKeyFormat);
        assertTrue(((EcKeyFormat) capabilities.getAuthKeyFormat()).isEdDsa());
        assertTrue("missing encrypt slot falls back to a valid key format",
                capabilities.getEncryptKeyFormat() instanceof RsaKeyFormat || capabilities.getEncryptKeyFormat() instanceof EcKeyFormat);
        assertEquals(3, capabilities.getPw1TriesLeft());
        assertEquals(3, capabilities.getPw3TriesLeft());

        ResponseApdu getAuthFingerprint = card.transceive(CommandApdu.create(0x00, 0xCA, 0x00, 0xC9));
        assertEquals(0x9000, getAuthFingerprint.getSw());
        assertArrayEquals(keys.authEdDsaFingerprint, getAuthFingerprint.getData());
        ResponseApdu getPwStatus = card.transceive(CommandApdu.create(0x00, 0xCA, 0x00, 0xC4));
        assertEquals(0x9000, getPwStatus.getSw());
        assertEquals(7, getPwStatus.getData().length);

        SecurityTokenInfo info = connection.readTokenInfo();
        assertArrayEquals(AID_A, info.getAid());
        assertEquals("Virtual Card A", info.getUserId());
        assertEquals("https://example.invalid/card-a", info.getUrl());
        assertEquals(1, info.getFingerprints().size());
        assertArrayEquals(keys.authEdDsaFingerprint, info.getFingerprints().get(0));
    }

    @Test
    public void invalidApdusAndWrongPinReturnExpectedStatusWords() throws Exception {
        VirtualOpenPgpCard card = VirtualOpenPgpCard.builder()
                .withAid(AID_A)
                .withAuthKey(keys.authEdDsaKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .build();
        card.connect();

        ResponseApdu unknownIns = card.transceive(CommandApdu.create(0x00, 0x99, 0x00, 0x00));
        assertEquals(0x6D00, unknownIns.getSw());

        ResponseApdu wrongAid = card.transceive(CommandApdu.create(
                0x00, 0xA4, 0x04, 0x00, Hex.decode("A000000617")));
        assertEquals(0x6A82, wrongAid.getSw());

        ResponseApdu wrongPin = card.transceive(CommandApdu.create(
                0x00, 0x20, 0x00, 0x81, "wrong".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0x63C2, wrongPin.getSw());
        wrongPin = card.transceive(CommandApdu.create(
                0x00, 0x20, 0x00, 0x81, "wrong".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0x63C1, wrongPin.getSw());
        wrongPin = card.transceive(CommandApdu.create(
                0x00, 0x20, 0x00, 0x81, "wrong".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0x63C0, wrongPin.getSw());
        wrongPin = card.transceive(CommandApdu.create(
                0x00, 0x20, 0x00, 0x81, "wrong".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0x6983, wrongPin.getSw());

        VirtualOpenPgpCard card2 = VirtualOpenPgpCard.builder()
                .withAid(AID_A)
                .withAuthKey(keys.authEdDsaKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .build();
        card2.connect();
        ResponseApdu goodPin = card2.transceive(CommandApdu.create(
                0x00, 0x20, 0x00, 0x81, PIN.getBytes(StandardCharsets.UTF_8)));
        assertEquals(0x9000, goodPin.getSw());

        // Signing slot is absent on this card, so authenticated PSO:CDS fails on bad data/key.
        ResponseApdu badSign = card2.transceive(CommandApdu.create(0x00, 0x2A, 0x9E, 0x9A, new byte[]{0x01}));
        assertEquals(0x6A80, badSign.getSw());

        ResponseApdu badPso = card2.transceive(CommandApdu.create(0x00, 0x2A, 0x9E, 0x9A, new byte[0]));
        assertEquals(0x6A80, badPso.getSw());
    }

    @Test
    public void rsaPsoDecipherReturnsDecryptedSessionKey() throws Exception {
        VirtualOpenPgpCard card = VirtualOpenPgpCard.builder()
                .withAid(AID_A)
                .withEncryptKey(keys.encryptRsaKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .withAuthKey(keys.authEdDsaKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .build();

        SecurityTokenConnection connection = SecurityTokenConnection.getInstanceForTransport(card, new Passphrase(PIN));
        connection.connectIfNecessary(RuntimeEnvironment.getApplication());

        byte[] sessionKey = new byte[35];
        sessionKey[0] = 0x09; // AES-256
        for (int i = 1; i < sessionKey.length - 2; i++) {
            sessionKey[i] = (byte) (i * 7 + 1);
        }
        sessionKey[sessionKey.length - 2] = 0x12;
        sessionKey[sessionKey.length - 1] = 0x34;

        byte[] encryptedMpi = encryptRsaSessionData(keys.encryptRsaKey.getPublicKey().getPublicKeyPacket().getKey(), sessionKey);
        byte[] decrypted = PsoDecryptTokenOp.create(connection).verifyAndDecryptSessionKey(encryptedMpi, null);

        assertArrayEquals(sessionKey, decrypted);
    }

    @Test
    public void rsaPsoComputeDigitalSignatureProducesVerifiableSignature() throws Exception {
        VirtualOpenPgpCard card = VirtualOpenPgpCard.builder()
                .withAid(AID_A)
                .withSignKey(keys.encryptRsaKey, VirtualCardTestKeys.KEY_PASSPHRASE)
                .build();

        SecurityTokenConnection connection = SecurityTokenConnection.getInstanceForTransport(card, new Passphrase(PIN));
        connection.connectIfNecessary(RuntimeEnvironment.getApplication());

        byte[] content = "virtual card sign test".getBytes(StandardCharsets.UTF_8);
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(content);
        byte[] signature = SecurityTokenPsoSignTokenOp.create(connection)
                .calculateSignature(hash, HashAlgorithmTags.SHA256);

        java.security.PublicKey publicKey = new JcaPGPKeyConverter()
                .setProvider(Constants.BOUNCY_CASTLE_PROVIDER_NAME)
                .getPublicKey(keys.encryptRsaKey.getPublicKey());
        Signature verifier = Signature.getInstance("SHA256withRSA", Constants.BOUNCY_CASTLE_PROVIDER_NAME);
        verifier.initVerify(publicKey);
        verifier.update(content);
        assertTrue("PSO:CDS signature must verify", verifier.verify(signature));
    }

    private static byte[] encryptRsaSessionData(
            org.bouncycastle.bcpg.BCPGKey publicKeyPacket, byte[] sessionData) {
        RSAPublicBCPGKey rsa = (RSAPublicBCPGKey) publicKeyPacket;
        BigInteger modulus = rsa.getModulus();
        BigInteger exponent = rsa.getPublicExponent();
        int k = (modulus.bitLength() + 7) / 8;
        byte[] em = new byte[k];
        em[0] = 0x00;
        em[1] = 0x02;
        for (int i = 2; i < k - sessionData.length - 1; i++) {
            em[i] = (byte) 0x42;
        }
        em[k - sessionData.length - 1] = 0x00;
        System.arraycopy(sessionData, 0, em, k - sessionData.length, sessionData.length);

        BigInteger ciphertext = new BigInteger(1, em).modPow(exponent, modulus);
        byte[] cipherBytes = new byte[k];
        byte[] raw = ciphertext.toByteArray();
        System.arraycopy(raw, Math.max(0, raw.length - k), cipherBytes,
                Math.max(0, k - raw.length), Math.min(k, raw.length));

        byte[] mpi = new byte[2 + k];
        int bitLength = modulus.bitLength();
        mpi[0] = (byte) ((bitLength >> 8) & 0xff);
        mpi[1] = (byte) (bitLength & 0xff);
        System.arraycopy(cipherBytes, 0, mpi, 2, k);
        return mpi;
    }
}
