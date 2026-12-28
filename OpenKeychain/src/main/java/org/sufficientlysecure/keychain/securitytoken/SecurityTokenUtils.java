/*
 * Copyright (C) 2017 Schürmann & Breitmoser GbR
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

package org.sufficientlysecure.keychain.securitytoken;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.util.Arrays;
import org.bouncycastle.util.encoders.Hex;
import org.sufficientlysecure.keychain.pgp.CanonicalizedSecretKey;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPrivateCrtKey;


public class SecurityTokenUtils {
    public static byte[] attributesFromSecretKey(KeyType slot, CanonicalizedSecretKey secretKey,
            KeyFormat currentKeyFormat, boolean withEccPublicKey)
            throws IOException {
        if (secretKey.isRSA()) {
            return attributesForRsaKey(secretKey.getBitStrength(), (RsaKeyFormat) currentKeyFormat);
        } else if (secretKey.isEC()) {
            byte[] oid = new ASN1ObjectIdentifier(secretKey.getCurveOid()).getEncoded();
            byte[] attrs = new byte[1 + (oid.length - 2) + (withEccPublicKey ? 1 : 0)];

            if (slot.equals(KeyType.ENCRYPT))
                attrs[0] = PublicKeyAlgorithmTags.ECDH;
            else { // SIGN and AUTH is ECDSA
                attrs[0] = PublicKeyAlgorithmTags.ECDSA;
            }

            System.arraycopy(oid, 2, attrs, 1, (oid.length - 2));

            if (withEccPublicKey) {
                attrs[attrs.length - 1] = (byte) 0xff;
            }

            return attrs;
        } else {
            throw new IOException("Unsupported key type");
        }
    }

    private static byte[] attributesForRsaKey(int modulusLength, RsaKeyFormat formatForKeyType) {
        RsaKeyFormat.RsaImportFormat algorithmFormat = formatForKeyType.rsaImportFormat();
        int exponentLength = formatForKeyType.exponentLength();

        int i = 0;
        byte[] attrs = new byte[6];
        attrs[i++] = (byte) RsaKeyFormat.ALGORITHM_ID;
        attrs[i++] = (byte) ((modulusLength >> 8) & 0xff);
        attrs[i++] = (byte) (modulusLength & 0xff);
        attrs[i++] = (byte) ((exponentLength >> 8) & 0xff);
        attrs[i++] = (byte) (exponentLength & 0xff);
        attrs[i] = algorithmFormat.getImportFormat();

        return attrs;
    }

    private static byte[] encodeTemplateLength(int length) throws IOException {
        if (length >= 65536) {
            throw new IOException("Unsupported key length");
        }
        return encodeLength(length, 0xFFFF);
    }

    public static byte[] createRSAPrivKeyTemplate(RSAPrivateCrtKey secretKey, KeyType slot,
            RsaKeyFormat format) throws IOException {
        ByteArrayOutputStream template = new ByteArrayOutputStream(),
                data = new ByteArrayOutputStream();

        int expLengthBytes = (format.exponentLength() + 7) / 8;
        // Public exponent
        template.write(new byte[]{(byte) 0x91, (byte) expLengthBytes});
        writeBits(data, secretKey.getPublicExponent(), expLengthBytes);

        final int modLengthBytes = format.modulusLength() / 8;
        final byte[] lengthByteArray = encodeTemplateLength(modLengthBytes / 2);

        // Prime P, length modLengthBytes / 2
        template.write(Hex.decode("92"));
        template.write(lengthByteArray);
        writeBits(data, secretKey.getPrimeP(), modLengthBytes / 2);

        // Prime Q, length modLengthBytes / 2
        template.write(Hex.decode("93"));
        template.write(lengthByteArray);
        writeBits(data, secretKey.getPrimeQ(), modLengthBytes / 2);


        if (format.rsaImportFormat().isIncludeCrt()) {
            // Coefficient (1/q mod p), length modLengthBytes / 2
            template.write(Hex.decode("94"));
            template.write(lengthByteArray);
            writeBits(data, secretKey.getCrtCoefficient(), modLengthBytes / 2);

            // Prime exponent P (d mod (p - 1)), length modLengthBytes / 2
            template.write(Hex.decode("95"));
            template.write(lengthByteArray);
            writeBits(data, secretKey.getPrimeExponentP(), modLengthBytes / 2);

            // Prime exponent Q (d mod (1 - 1)), length modLengthBytes / 2
            template.write(Hex.decode("96"));
            template.write(lengthByteArray);
            writeBits(data, secretKey.getPrimeExponentQ(), modLengthBytes / 2);
        }

        if (format.rsaImportFormat().isIncludeModulus()) {
            // Modulus, length modLengthBytes, last item in private key template
            template.write(Hex.decode("97"));
            template.write(encodeTemplateLength(modLengthBytes));
            writeBits(data, secretKey.getModulus(), modLengthBytes);
        }

        return wrapPrivateKeyTemplate(slot, template.toByteArray(), data.toByteArray());
    }

    public static byte[] createECPrivKeyTemplate(ECPrivateKey secretKey, ECPublicKey publicKey, KeyType slot,
            EcKeyFormat format) throws IOException {
        ByteArrayOutputStream template = new ByteArrayOutputStream(),
                data = new ByteArrayOutputStream();

        final int csize = (int) Math.ceil(publicKey.getParams().getCurve().getField().getFieldSize() / 8.0);

        writeBits(data, secretKey.getS(), csize);
        template.write(Hex.decode("92"));
        template.write(encodeLength(data.size()));

        if (format.withPubkey()) {
            data.write(encodeUncompressedEcPoint(publicKey, csize));
            template.write(Hex.decode("99"));
            template.write(encodeLength(1 + 2 * csize));
        }

        return wrapPrivateKeyTemplate(slot, template.toByteArray(), data.toByteArray());
    }

    private static byte[] wrapPrivateKeyTemplate(KeyType slot, byte[] template, byte[] data)
            throws IOException {
        // Ext header list data
        // Control Reference Template to indicate the private key
        ByteArrayOutputStream stream = new ByteArrayOutputStream();
        stream.write(slot.getSlot());
        stream.write(0);

        // Cardholder private key template
        stream.write(Hex.decode("7F48"));
        stream.write(encodeLength(template.length));
        stream.write(template);

        // Concatenation of key data as defined in DO 7F48
        stream.write(Hex.decode("5F48"));
        stream.write(encodeLength(data.length));
        stream.write(data);

        // Result tlv
        ByteArrayOutputStream res = new ByteArrayOutputStream();
        res.write(Hex.decode("4D"));
        res.write(encodeLength(stream.size()));
        res.write(stream.toByteArray());
        return res.toByteArray();
    }

    static byte[] encodeUncompressedEcPoint(ECPublicKey publicKey, int csize) {
        ByteArrayOutputStream point = new ByteArrayOutputStream();
        point.write(0x04);
        writeBits(point, publicKey.getW().getAffineX(), csize);
        writeBits(point, publicKey.getW().getAffineY(), csize);
        return point.toByteArray();
    }

    static byte[] encodeLength(int len) {
        return encodeLength(len, 0xFFFFFF);
    }

    public static byte[] encodeLength(int len, int maxLength) {
        if (len < 0) {
            throw new IllegalArgumentException("length is negative");
        } else if (len > maxLength) {
            throw new IllegalArgumentException("length is too big: " + len);
        }
        byte[] res;
        if (len < 128) {
            res = new byte[1];
            res[0] = (byte) len;
        } else if (len < 256) {
            res = new byte[2];
            res[0] = -127;
            res[1] = (byte) len;
        } else if (len < 65536) {
            res = new byte[3];
            res[0] = -126;
            res[1] = (byte) (len / 256);
            res[2] = (byte) (len % 256);
        } else {
            res = new byte[4];

            res[0] = -125;
            res[1] = (byte) (len / 65536);
            res[2] = (byte) (len / 256);
            res[3] = (byte) (len % 256);
        }
        return res;
    }

    static void writeBits(ByteArrayOutputStream stream, BigInteger value, int width) {
        if (value.signum() == -1) {
            throw new IllegalArgumentException("value is negative");
        } else if (width <= 0) {
            throw new IllegalArgumentException("width <= 0");
        }

        final byte[] prime = value.toByteArray();
        int skip = 0;

        while ((skip < prime.length) && (prime[skip] == 0)) ++skip;

        if ((prime.length - skip) > width) {
            throw new IllegalArgumentException("not enough width to fit value: "
                    + (prime.length - skip) + "/" + width);
        }

        byte[] res = new byte[width];

        System.arraycopy(prime, skip,
                res, width - (prime.length - skip),
                prime.length - skip);

        stream.write(res, 0, width);
        Arrays.fill(res, (byte) 0);
        Arrays.fill(prime, (byte) 0);
    }
}
