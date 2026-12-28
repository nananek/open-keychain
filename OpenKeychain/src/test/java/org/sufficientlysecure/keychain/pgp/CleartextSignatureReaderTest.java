package org.sufficientlysecure.keychain.pgp;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import org.bouncycastle.bcpg.ArmoredInputStream;
import org.junit.Assert;
import org.junit.Test;

public class CleartextSignatureReaderTest {
    @Test
    public void canonicalizeHandlesLfCrlfAndMixedLineEndings() throws Exception {
        byte[] input = "first  \r\nsecond\t\nthird \rfourth"
                .getBytes(StandardCharsets.UTF_8);

        byte[] canonical = CleartextSignatureReader.canonicalize(input);

        Assert.assertArrayEquals("first\r\nsecond\r\nthird\r\nfourth".getBytes(StandardCharsets.UTF_8),
                canonical);
    }

    @Test
    public void canonicalizeTrimsTrailingWhitespaceAndPreservesBlankLines() throws Exception {
        byte[] input = " a \t \n\nb  \n".getBytes(StandardCharsets.UTF_8);

        byte[] canonical = CleartextSignatureReader.canonicalize(input);

        Assert.assertArrayEquals(" a\r\n\r\nb".getBytes(StandardCharsets.UTF_8), canonical);
    }

    @Test
    public void canonicalizeFirstEmptyLineStillSeparatesFollowingLine() throws Exception {
        byte[] input = "   \nnext".getBytes(StandardCharsets.UTF_8);

        byte[] canonical = CleartextSignatureReader.canonicalize(input);

        Assert.assertArrayEquals("\r\nnext".getBytes(StandardCharsets.UTF_8), canonical);
    }

    @Test
    public void readClearTextUsesPlatformSeparatorForBodyAndCrlfForSignature() throws Exception {
        String armored = "-----BEGIN PGP SIGNED MESSAGE-----\n"
                + "Hash: SHA256\n"
                + "\n"
                + "- - dashed line\r\n"
                + "plain  \n"
                + "last\n"
                + "-----BEGIN PGP SIGNATURE-----\n";
        ArmoredInputStream in = new ArmoredInputStream(
                new ByteArrayInputStream(armored.getBytes(StandardCharsets.UTF_8)));

        CleartextSignatureReader.Result result = CleartextSignatureReader.readClearText(in);

        String lineSeparator = System.getProperty("line.separator");
        String expectedBody = "- dashed line" + lineSeparator
                + "plain  " + lineSeparator
                + "last" + lineSeparator;
        Assert.assertEquals(expectedBody,
                new String(result.getClearText(), StandardCharsets.UTF_8));
        Assert.assertArrayEquals("- dashed line\r\nplain\r\nlast".getBytes(StandardCharsets.UTF_8),
                result.getCanonicalSignatureData());
    }
}
