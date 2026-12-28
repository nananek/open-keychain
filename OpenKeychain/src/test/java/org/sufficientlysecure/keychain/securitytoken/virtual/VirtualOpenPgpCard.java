package org.sufficientlysecure.keychain.securitytoken.virtual;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import androidx.annotation.Nullable;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.x9.ECNamedCurveTable;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.bcpg.BCPGKey;
import org.bouncycastle.bcpg.ECPublicBCPGKey;
import org.bouncycastle.bcpg.ECSecretBCPGKey;
import org.bouncycastle.bcpg.EdDSAPublicBCPGKey;
import org.bouncycastle.bcpg.EdSecretBCPGKey;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.RSAPublicBCPGKey;
import org.bouncycastle.bcpg.RSASecretBCPGKey;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.RSABlindedEngine;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.HMacDSAKCalculator;
import org.bouncycastle.math.ec.ECPoint;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPPrivateKey;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPSecretKey;
import org.bouncycastle.openpgp.operator.jcajce.JcePBESecretKeyDecryptorBuilder;
import org.bouncycastle.util.BigIntegers;
import org.bouncycastle.util.encoders.Hex;
import org.sufficientlysecure.keychain.Constants;
import org.sufficientlysecure.keychain.securitytoken.CommandApdu;
import org.sufficientlysecure.keychain.securitytoken.EcKeyFormat;
import org.sufficientlysecure.keychain.securitytoken.KeyFormat;
import org.sufficientlysecure.keychain.securitytoken.KeyType;
import org.sufficientlysecure.keychain.securitytoken.ResponseApdu;
import org.sufficientlysecure.keychain.securitytoken.RsaKeyFormat;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenInfo.TokenType;
import org.sufficientlysecure.keychain.securitytoken.SecurityTokenInfo.TransportType;
import org.sufficientlysecure.keychain.securitytoken.Transport;
import org.sufficientlysecure.keychain.util.Passphrase;

/**
 * Minimal OpenPGP smart card emulator for tests.
 *
 * It implements the APDU subset used by OpenKeychain: SELECT, GET DATA, VERIFY,
 * PSO: COMPUTE DIGITAL SIGNATURE, PSO: DECIPHER, INTERNAL AUTHENTICATE and
 * GET CHALLENGE. Signing, decryption and authentication operate on the supplied
 * real PGP keys.
 */
public class VirtualOpenPgpCard implements Transport {

    private static final int SW_SUCCESS = 0x9000;
    private static final int SW_WRONG_LENGTH = 0x6700;
    private static final int SW_SECURITY_STATUS_NOT_SATISFIED = 0x6982;
    private static final int SW_AUTHENTICATION_BLOCKED = 0x6983;
    private static final int SW_WRONG_DATA = 0x6A80;
    private static final int SW_FILE_NOT_FOUND = 0x6A82;
    private static final int SW_WRONG_P1P2 = 0x6A86;
    private static final int SW_REFERENCED_DATA_NOT_FOUND = 0x6A88;
    private static final int SW_INS_NOT_SUPPORTED = 0x6D00;

    private static final int INS_SELECT = 0xA4;
    private static final int INS_VERIFY = 0x20;
    private static final int INS_GET_DATA = 0xCA;
    private static final int INS_PERFORM_SECURITY_OPERATION = 0x2A;
    private static final int INS_INTERNAL_AUTHENTICATE = 0x88;
    private static final int INS_GET_CHALLENGE = 0x84;

    private static final int PSO_SIGN_P1 = 0x9E;
    private static final int PSO_SIGN_P2 = 0x9A;
    private static final int PSO_DECIPHER_P1 = 0x80;
    private static final int PSO_DECIPHER_P2 = 0x86;

    private static final byte[] OPENPGP_AID_PREFIX = Hex.decode("D27600012401");
    private static final byte[] DEFAULT_AID = Hex.decode("D2760001240102000006036431150000");
    private static final byte[] HISTORICAL_BYTES = Hex.decode("007300004090");

    private static final int MAX_PIN_TRIES = 3;

    private final byte[] aid;
    private final String pin;
    private final String adminPin;
    private final String userId;
    private final String url;
    private final TokenType tokenType;
    private final TransportType transportType;
    private final VirtualKey signKey;
    private final VirtualKey encryptKey;
    private final VirtualKey authKey;

    private int pw1TriesLeft = MAX_PIN_TRIES;
    private int pw3TriesLeft = MAX_PIN_TRIES;
    private boolean pw1ValidForSignature;
    private boolean pw1ValidForOther;
    private boolean pw3Valid;
    private boolean connected;
    private int challengeCounter;

    private VirtualOpenPgpCard(Builder builder) {
        this.aid = builder.aid.clone();
        this.pin = builder.pin;
        this.adminPin = builder.adminPin;
        this.userId = builder.userId;
        this.url = builder.url;
        this.tokenType = builder.tokenType;
        this.transportType = builder.transportType;
        this.signKey = builder.signKey;
        this.encryptKey = builder.encryptKey;
        this.authKey = builder.authKey;
    }

    public static Builder builder() {
        return new Builder();
    }

    public byte[] getAid() {
        return aid.clone();
    }

    public int getPw1TriesLeft() {
        return pw1TriesLeft;
    }

    public byte[] getAuthFingerprint() {
        return fingerprintOf(authKey);
    }

    public byte[] getSignFingerprint() {
        return fingerprintOf(signKey);
    }

    public byte[] getEncryptFingerprint() {
        return fingerprintOf(encryptKey);
    }

    @Override
    public ResponseApdu transceive(CommandApdu command) throws IOException {
        if (!connected) {
            throw new IOException("Virtual card is not connected");
        }

        int ins = command.getINS();
        switch (ins) {
            case INS_SELECT:
                return handleSelect(command);
            case INS_GET_DATA:
                return handleGetData(command);
            case INS_VERIFY:
                return handleVerify(command);
            case INS_PERFORM_SECURITY_OPERATION:
                return handlePso(command);
            case INS_INTERNAL_AUTHENTICATE:
                return handleInternalAuthenticate(command);
            case INS_GET_CHALLENGE:
                return handleGetChallenge(command);
            default:
                return sw(SW_INS_NOT_SUPPORTED);
        }
    }

    @Override
    public void release() {
        connected = false;
    }

    @Override
    public boolean isConnected() {
        return connected;
    }

    @Override
    public boolean isPersistentConnectionAllowed() {
        // Keep test cards independent from the static SecurityTokenConnection cache.
        return false;
    }

    @Override
    public void connect() {
        connected = true;
    }

    @Override
    public TransportType getTransportType() {
        return transportType;
    }

    @Nullable
    @Override
    public TokenType getTokenTypeIfAvailable() {
        return tokenType;
    }

    private ResponseApdu handleSelect(CommandApdu command) throws IOException {
        if (command.getP1() != 0x04) {
            return sw(SW_WRONG_P1P2);
        }
        byte[] data = command.getData();
        if (data.length < OPENPGP_AID_PREFIX.length
                || !Arrays.equals(Arrays.copyOf(data, OPENPGP_AID_PREFIX.length), OPENPGP_AID_PREFIX)) {
            return sw(SW_FILE_NOT_FOUND);
        }
        return sw(SW_SUCCESS);
    }

    private ResponseApdu handleGetData(CommandApdu command) throws IOException {
        int p1 = command.getP1();
        int p2 = command.getP2();
        if (p1 == 0x00 && p2 == 0x6E) {
            return ok(buildApplicationRelatedData());
        }
        if (p1 == 0x00 && p2 == 0x65) {
            return ok(encodeHolderName(userId));
        }
        if (p1 == 0x5F && p2 == 0x50) {
            return ok(url.getBytes(StandardCharsets.UTF_8));
        }
        if (p1 == 0x00 && p2 == 0xC4) {
            return ok(buildPwStatusBytes());
        }
        if (p1 == 0x00 && p2 == 0xC7) {
            return ok(getSignFingerprint());
        }
        if (p1 == 0x00 && p2 == 0xC8) {
            return ok(getEncryptFingerprint());
        }
        if (p1 == 0x00 && p2 == 0xC9) {
            return ok(getAuthFingerprint());
        }
        if (p1 == 0x00 && p2 == 0xF9) {
            // Empty KDF.DO means plain UTF-8 PINs are used.
            return ok(new byte[0]);
        }
        return sw(SW_REFERENCED_DATA_NOT_FOUND);
    }

    private ResponseApdu handleVerify(CommandApdu command) {
        int p2 = command.getP2();
        byte[] pinBytes = command.getData();
        if (pinBytes.length == 0) {
            return sw(SW_WRONG_LENGTH);
        }
        String presentedPin = new String(pinBytes, StandardCharsets.UTF_8);

        if (p2 == 0x81 || p2 == 0x82) {
            if (pw1TriesLeft == 0) {
                return sw(SW_AUTHENTICATION_BLOCKED);
            }
            if (!pin.equals(presentedPin)) {
                pw1TriesLeft = Math.max(0, pw1TriesLeft - 1);
                return sw(0x63C0 | pw1TriesLeft);
            }
            pw1TriesLeft = MAX_PIN_TRIES;
            pw1ValidForSignature = p2 == 0x81;
            pw1ValidForOther = p2 == 0x82;
            return sw(SW_SUCCESS);
        }
        if (p2 == 0x83) {
            if (pw3TriesLeft == 0) {
                return sw(SW_AUTHENTICATION_BLOCKED);
            }
            if (!adminPin.equals(presentedPin)) {
                pw3TriesLeft = Math.max(0, pw3TriesLeft - 1);
                return sw(0x63C0 | pw3TriesLeft);
            }
            pw3TriesLeft = MAX_PIN_TRIES;
            pw3Valid = true;
            return sw(SW_SUCCESS);
        }
        return sw(SW_WRONG_P1P2);
    }

    private ResponseApdu handlePso(CommandApdu command) {
        int p1 = command.getP1();
        int p2 = command.getP2();
        byte[] data = command.getData();
        try {
            if (p1 == PSO_SIGN_P1 && p2 == PSO_SIGN_P2) {
                if (!pw1ValidForSignature) {
                    return sw(SW_SECURITY_STATUS_NOT_SATISFIED);
                }
                if (signKey == null || data.length == 0) {
                    return sw(SW_WRONG_DATA);
                }
                return ok(signKey.sign(data));
            }
            if (p1 == PSO_DECIPHER_P1 && p2 == PSO_DECIPHER_P2) {
                if (!pw1ValidForOther) {
                    return sw(SW_SECURITY_STATUS_NOT_SATISFIED);
                }
                if (encryptKey == null || data.length == 0) {
                    return sw(SW_WRONG_DATA);
                }
                return ok(encryptKey.decrypt(data));
            }
        } catch (IOException | RuntimeException e) {
            return sw(SW_WRONG_DATA);
        }
        return sw(SW_WRONG_P1P2);
    }

    private ResponseApdu handleInternalAuthenticate(CommandApdu command) {
        if (command.getP1() != 0x00 || command.getP2() != 0x00) {
            return sw(SW_WRONG_P1P2);
        }
        if (!pw1ValidForOther) {
            return sw(SW_SECURITY_STATUS_NOT_SATISFIED);
        }
        byte[] data = command.getData();
        if (authKey == null || data.length == 0) {
            return sw(SW_WRONG_DATA);
        }
        try {
            return ok(authKey.sign(data));
        } catch (IOException | RuntimeException e) {
            return sw(SW_WRONG_DATA);
        }
    }

    private ResponseApdu handleGetChallenge(CommandApdu command) {
        if (command.getP1() != 0x00 || command.getP2() != 0x00) {
            return sw(SW_WRONG_P1P2);
        }
        byte[] challenge = new byte[8];
        challengeCounter++;
        challenge[0] = (byte) (challengeCounter >> 24);
        challenge[1] = (byte) (challengeCounter >> 16);
        challenge[2] = (byte) (challengeCounter >> 8);
        challenge[3] = (byte) challengeCounter;
        return ok(challenge);
    }

    private byte[] buildApplicationRelatedData() throws IOException {
        byte[] c0 = tlv(0xC0, new byte[]{
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00
        });
        byte[] c1 = tlv(0xC1, formatFor(signKey, KeyType.SIGN).toBytes(KeyType.SIGN));
        byte[] c2 = tlv(0xC2, formatFor(encryptKey, KeyType.ENCRYPT).toBytes(KeyType.ENCRYPT));
        byte[] c3 = tlv(0xC3, formatFor(authKey, KeyType.AUTH).toBytes(KeyType.AUTH));
        byte[] c4 = tlv(0xC4, buildPwStatusBytes());
        byte[] c5 = tlv(0xC5, concat(getSignFingerprint(), getEncryptFingerprint(), getAuthFingerprint()));
        byte[] ddo = tlv(0x73, concat(c0, c1, c2, c3, c4, c5));

        byte[] appData = concat(
                tlv(0x4F, aid),
                tlv(0x5F52, HISTORICAL_BYTES),
                ddo);
        return tlv(0x6E, appData);
    }

    private byte[] buildPwStatusBytes() {
        return new byte[]{
                0x00,
                0x7f,
                0x7f,
                0x7f,
                (byte) pw1TriesLeft,
                (byte) 0x03,
                (byte) pw3TriesLeft
        };
    }

    private static byte[] encodeHolderName(String name) {
        byte[] raw = name.getBytes(StandardCharsets.UTF_8);
        byte[] result = new byte[4 + raw.length];
        result[3] = (byte) raw.length;
        System.arraycopy(raw, 0, result, 4, raw.length);
        return result;
    }

    private static KeyFormat formatFor(@Nullable VirtualKey key, KeyType slot) {
        if (key != null) {
            return key.keyFormat;
        }
        return RsaKeyFormat.getInstanceDefault2048BitFormat();
    }

    private static byte[] fingerprintOf(@Nullable VirtualKey key) {
        if (key != null) {
            return key.fingerprint.clone();
        }
        return new byte[20];
    }

    private static byte[] tlv(int tag, byte[] value) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (tag <= 0xff) {
            out.write(tag);
        } else {
            out.write((tag >> 8) & 0xff);
            out.write(tag & 0xff);
        }
        int len = value.length;
        if (len < 0x80) {
            out.write(len);
        } else if (len <= 0xff) {
            out.write(0x81);
            out.write(len);
        } else if (len <= 0xffff) {
            out.write(0x82);
            out.write((len >> 8) & 0xff);
            out.write(len & 0xff);
        } else {
            throw new IOException("TLV value too long: " + len);
        }
        out.write(value);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... arrays) {
        int total = 0;
        for (byte[] array : arrays) {
            total += array.length;
        }
        byte[] result = new byte[total];
        int offset = 0;
        for (byte[] array : arrays) {
            System.arraycopy(array, 0, result, offset, array.length);
            offset += array.length;
        }
        return result;
    }

    private static ResponseApdu ok(byte[] data) {
        byte[] bytes = new byte[data.length + 2];
        System.arraycopy(data, 0, bytes, 0, data.length);
        bytes[bytes.length - 2] = (byte) (SW_SUCCESS >> 8);
        bytes[bytes.length - 1] = (byte) SW_SUCCESS;
        return ResponseApdu.fromBytes(bytes);
    }

    private static ResponseApdu sw(int sw) {
        return ResponseApdu.fromBytes(new byte[]{(byte) (sw >> 8), (byte) sw});
    }

    public static class Builder {
        private byte[] aid = DEFAULT_AID.clone();
        private String pin = "123456";
        private String adminPin = "12345678";
        private String userId = "Virtual Card";
        private String url = "";
        private TokenType tokenType = TokenType.UNKNOWN;
        private TransportType transportType = TransportType.NFC;
        private VirtualKey signKey;
        private VirtualKey encryptKey;
        private VirtualKey authKey;

        public Builder withAid(byte[] aid) {
            this.aid = aid.clone();
            return this;
        }

        public Builder withSerial(byte[] serial) {
            this.aid = concat(Hex.decode("D276000124010200"), serial);
            return this;
        }

        public Builder withPin(String pin) {
            this.pin = pin;
            return this;
        }

        public Builder withAdminPin(String adminPin) {
            this.adminPin = adminPin;
            return this;
        }

        public Builder withUserId(String userId) {
            this.userId = userId;
            return this;
        }

        public Builder withUrl(String url) {
            this.url = url;
            return this;
        }

        public Builder withTokenType(TokenType tokenType) {
            this.tokenType = tokenType;
            return this;
        }

        public Builder withTransportType(TransportType transportType) {
            this.transportType = transportType;
            return this;
        }

        public Builder withSignKey(PGPSecretKey secretKey, String passphrase) throws IOException {
            this.signKey = VirtualKey.from(secretKey, passphrase);
            return this;
        }

        public Builder withEncryptKey(PGPSecretKey secretKey, String passphrase) throws IOException {
            this.encryptKey = VirtualKey.from(secretKey, passphrase);
            return this;
        }

        public Builder withAuthKey(PGPSecretKey secretKey, String passphrase) throws IOException {
            this.authKey = VirtualKey.from(secretKey, passphrase);
            return this;
        }

        public VirtualOpenPgpCard build() {
            return new VirtualOpenPgpCard(this);
        }
    }

    static class VirtualKey {
        final PGPPublicKey publicKey;
        final byte[] fingerprint;
        final KeyFormat keyFormat;
        final int algorithm;

        private byte[] rsaModulus;
        private byte[] rsaPublicExponent;
        private byte[] rsaPrivateExponent;
        private byte[] rsaP;
        private byte[] rsaQ;
        private byte[] rsaDP;
        private byte[] rsaDQ;
        private byte[] rsaQInv;

        private ASN1ObjectIdentifier curveOid;
        private ECDomainParameters ecDomain;
        private BigInteger ecD;

        private byte[] edSeed;

        private VirtualKey(PGPSecretKey secretKey, String passphrase) throws IOException {
            this.publicKey = secretKey.getPublicKey();
            this.fingerprint = publicKey.getFingerprint();
            this.algorithm = publicKey.getAlgorithm();

            PGPPrivateKey privateKey;
            try {
                char[] pass = passphrase == null ? new char[0] : passphrase.toCharArray();
                privateKey = secretKey.extractPrivateKey(new JcePBESecretKeyDecryptorBuilder()
                        .setProvider(Constants.BOUNCY_CASTLE_PROVIDER_NAME)
                        .build(pass));
            } catch (PGPException e) {
                throw new IOException("Unable to extract test card key", e);
            }
            BCPGKey privateKeyPacket = privateKey.getPrivateKeyDataPacket();
            BCPGKey publicKeyPacket = publicKey.getPublicKeyPacket().getKey();

            this.rsaModulus = null;
            this.rsaPublicExponent = null;
            this.rsaPrivateExponent = null;
            this.rsaP = null;
            this.rsaQ = null;
            this.rsaDP = null;
            this.rsaDQ = null;
            this.rsaQInv = null;
            this.curveOid = null;
            this.ecDomain = null;
            this.ecD = null;
            this.edSeed = null;

            switch (algorithm) {
                case PublicKeyAlgorithmTags.RSA_GENERAL:
                case PublicKeyAlgorithmTags.RSA_SIGN:
                case PublicKeyAlgorithmTags.RSA_ENCRYPT: {
                    RSAPublicBCPGKey rsaPub = (RSAPublicBCPGKey) publicKeyPacket;
                    RSASecretBCPGKey rsaPriv = (RSASecretBCPGKey) privateKeyPacket;
                    this.rsaModulus = toFixedUnsigned(rsaPub.getModulus(),
                            (rsaPub.getModulus().bitLength() + 7) / 8);
                    this.rsaPublicExponent = toFixedUnsigned(rsaPub.getPublicExponent(),
                            (rsaPub.getPublicExponent().bitLength() + 7) / 8);
                    this.rsaPrivateExponent = toFixedUnsigned(rsaPriv.getPrivateExponent(),
                            (rsaPub.getModulus().bitLength() + 7) / 8);
                    this.rsaP = rsaPriv.getPrimeP().toByteArray();
                    this.rsaQ = rsaPriv.getPrimeQ().toByteArray();
                    this.rsaDP = rsaPriv.getPrimeExponentP().toByteArray();
                    this.rsaDQ = rsaPriv.getPrimeExponentQ().toByteArray();
                    this.rsaQInv = rsaPriv.getCrtCoefficient().toByteArray();
                    int modulusBits = rsaPub.getModulus().bitLength();
                    this.keyFormat = RsaKeyFormat.getInstance(modulusBits, 4,
                            RsaKeyFormat.RsaImportFormat.CRT_WITH_MODULUS);
                    break;
                }
                case PublicKeyAlgorithmTags.ECDSA:
                case PublicKeyAlgorithmTags.ECDH: {
                    ECPublicBCPGKey ecPub = (ECPublicBCPGKey) publicKeyPacket;
                    ECSecretBCPGKey ecPriv = (ECSecretBCPGKey) privateKeyPacket;
                    this.curveOid = ecPub.getCurveOID();
                    X9ECParameters x9 = ECNamedCurveTable.getByOID(curveOid);
                    if (x9 == null) {
                        throw new IOException("Unsupported EC curve: " + curveOid);
                    }
                    this.ecDomain = new ECDomainParameters(
                            x9.getCurve(), x9.getG(), x9.getN(), x9.getH());
                    this.ecD = ecPriv.getX();
                    this.keyFormat = EcKeyFormat.getInstance(algorithm, curveOid, true);
                    break;
                }
                case PublicKeyAlgorithmTags.EDDSA: {
                    EdDSAPublicBCPGKey edPub = (EdDSAPublicBCPGKey) publicKeyPacket;
                    EdSecretBCPGKey edPriv = (EdSecretBCPGKey) privateKeyPacket;
                    this.curveOid = edPub.getCurveOID();
                    this.edSeed = BigIntegers.asUnsignedByteArray(32, edPriv.getX());
                    this.keyFormat = EcKeyFormat.getInstance(PublicKeyAlgorithmTags.EDDSA, curveOid, true);
                    break;
                }
                default:
                    throw new IOException("Unsupported virtual card key algorithm: " + algorithm);
            }
        }

        static VirtualKey from(PGPSecretKey secretKey, String passphrase) throws IOException {
            return new VirtualKey(secretKey, passphrase);
        }

        byte[] sign(byte[] data) throws IOException {
            switch (algorithm) {
                case PublicKeyAlgorithmTags.RSA_GENERAL:
                case PublicKeyAlgorithmTags.RSA_SIGN:
                case PublicKeyAlgorithmTags.RSA_ENCRYPT:
                    return rsaPrivateOperation(padPkcs1Type1(data));
                case PublicKeyAlgorithmTags.ECDSA:
                    return ecdsaSign(data);
                case PublicKeyAlgorithmTags.EDDSA:
                    return eddsaSign(data);
                default:
                    throw new IOException("Unsupported signing algorithm: " + algorithm);
            }
        }

        byte[] decrypt(byte[] data) throws IOException {
            switch (algorithm) {
                case PublicKeyAlgorithmTags.RSA_GENERAL:
                case PublicKeyAlgorithmTags.RSA_ENCRYPT:
                case PublicKeyAlgorithmTags.RSA_SIGN: {
                    int modulusBytes = rsaModulus.length;
                    if (data.length != modulusBytes + 1 || data[0] != 0x00) {
                        throw new IOException("Invalid RSA decipher payload");
                    }
                    byte[] ciphertext = Arrays.copyOfRange(data, 1, data.length);
                    byte[] decrypted = rsaPrivateOperation(ciphertext);
                    return removePkcs1Type2Padding(decrypted);
                }
                case PublicKeyAlgorithmTags.ECDH:
                    return ecdhDecrypt(data);
                default:
                    throw new IOException("Unsupported decryption algorithm: " + algorithm);
            }
        }

        private byte[] rsaPrivateOperation(byte[] input) {
            BigInteger n = new BigInteger(1, rsaModulus);
            BigInteger e = new BigInteger(1, rsaPublicExponent);
            BigInteger d = new BigInteger(1, rsaPrivateExponent);
            BigInteger p = new BigInteger(1, rsaP);
            BigInteger q = new BigInteger(1, rsaQ);
            BigInteger dP = new BigInteger(1, rsaDP);
            BigInteger dQ = new BigInteger(1, rsaDQ);
            BigInteger qInv = new BigInteger(1, rsaQInv);
            RSAPrivateCrtKeyParameters key = new RSAPrivateCrtKeyParameters(n, e, d, p, q, dP, dQ, qInv);
            RSABlindedEngine engine = new RSABlindedEngine();
            engine.init(true, key);
            byte[] result = engine.processBlock(input, 0, input.length);
            if (result.length == rsaModulus.length) {
                return result;
            }
            byte[] fixed = new byte[rsaModulus.length];
            System.arraycopy(result, 0, fixed, fixed.length - result.length, result.length);
            return fixed;
        }

        private byte[] padPkcs1Type1(byte[] data) throws IOException {
            int k = rsaModulus.length;
            if (data.length > k - 11) {
                throw new IOException("Data too long for RSA signature");
            }
            byte[] em = new byte[k];
            em[0] = 0x00;
            em[1] = 0x01;
            Arrays.fill(em, 2, k - data.length - 1, (byte) 0xff);
            em[k - data.length - 1] = 0x00;
            System.arraycopy(data, 0, em, k - data.length, data.length);
            return em;
        }

        private static byte[] removePkcs1Type2Padding(byte[] em) throws IOException {
            if (em.length < 11 || em[0] != 0x00 || em[1] != 0x02) {
                throw new IOException("Invalid PKCS#1 type 2 padding");
            }
            int separator = -1;
            for (int i = 2; i < em.length; i++) {
                if (em[i] == 0x00) {
                    separator = i;
                    break;
                }
            }
            if (separator < 0 || separator < 10) {
                throw new IOException("Invalid PKCS#1 type 2 separator");
            }
            return Arrays.copyOfRange(em, separator + 1, em.length);
        }

        private byte[] ecdsaSign(byte[] hash) throws IOException {
            if (ecDomain == null) {
                throw new IOException("ECDSA domain parameters missing");
            }
            ECDSASigner signer = new ECDSASigner(new HMacDSAKCalculator(new SHA256Digest()));
            signer.init(true, new ECPrivateKeyParameters(ecD, ecDomain));
            BigInteger[] rs = signer.generateSignature(hash);
            int fieldSize = (ecDomain.getCurve().getFieldSize() + 7) / 8;
            byte[] signature = new byte[fieldSize * 2];
            writeFixed(rs[0], signature, 0, fieldSize);
            writeFixed(rs[1], signature, fieldSize, fieldSize);
            return signature;
        }

        private byte[] eddsaSign(byte[] data) {
            Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(edSeed, 0);
            Ed25519Signer signer = new Ed25519Signer();
            signer.init(true, privateKey);
            signer.update(data, 0, data.length);
            return signer.generateSignature();
        }

        private byte[] ecdhDecrypt(byte[] data) throws IOException {
            if (ecDomain == null) {
                throw new IOException("ECDH domain parameters missing");
            }
            byte[] pointBytes = extractTlvValue(data, 0xA6);
            pointBytes = extractTlvValue(pointBytes, 0x7F49);
            pointBytes = extractTlvValue(pointBytes, 0x86);

            ECPoint point = ecDomain.getCurve().decodePoint(pointBytes);
            if (!point.isValid()) {
                throw new IOException("Invalid ECDH point");
            }
            org.bouncycastle.crypto.agreement.ECDHBasicAgreement agreement =
                    new org.bouncycastle.crypto.agreement.ECDHBasicAgreement();
            agreement.init(new ECPrivateKeyParameters(ecD, ecDomain));
            BigInteger shared = agreement.calculateAgreement(new ECPublicKeyParameters(point, ecDomain));
            int fieldSize = (ecDomain.getCurve().getFieldSize() + 7) / 8;
            return toFixedUnsigned(shared, fieldSize);
        }

        private static byte[] extractTlvValue(byte[] data, int wantedTag) throws IOException {
            int pos = 0;
            while (pos < data.length) {
                int first = data[pos++] & 0xff;
                int tag = first;
                if ((first & 0x1f) == 0x1f) {
                    if (pos >= data.length) {
                        throw new IOException("Truncated TLV tag");
                    }
                    tag = (first << 8) | (data[pos++] & 0x7f);
                }
                if (pos >= data.length) {
                    throw new IOException("Truncated TLV length");
                }
                int len = data[pos++] & 0xff;
                if (len == 0x81) {
                    if (pos >= data.length) {
                        throw new IOException("Truncated TLV length");
                    }
                    len = data[pos++] & 0xff;
                } else if (len == 0x82) {
                    if (pos + 1 >= data.length) {
                        throw new IOException("Truncated TLV length");
                    }
                    len = ((data[pos] & 0xff) << 8) | (data[pos + 1] & 0xff);
                    pos += 2;
                } else if (len >= 0x80) {
                    throw new IOException("Invalid TLV length");
                }
                if (pos + len > data.length) {
                    throw new IOException("Truncated TLV value");
                }
                if (tag == wantedTag) {
                    return Arrays.copyOfRange(data, pos, pos + len);
                }
                pos += len;
            }
            throw new IOException("TLV tag not found: " + Integer.toHexString(wantedTag));
        }

        private static void writeFixed(BigInteger value, byte[] output, int offset, int length) {
            byte[] raw = BigIntegers.asUnsignedByteArray(value);
            if (raw.length > length) {
                System.arraycopy(raw, raw.length - length, output, offset, length);
            } else {
                System.arraycopy(raw, 0, output, offset + length - raw.length, raw.length);
            }
        }

        private static byte[] toFixedUnsigned(BigInteger value, int length) {
            byte[] result = new byte[length];
            writeFixed(value, result, 0, length);
            return result;
        }
    }
}
