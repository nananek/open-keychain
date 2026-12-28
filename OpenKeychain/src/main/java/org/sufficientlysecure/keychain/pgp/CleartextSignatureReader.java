/*
 * Copyright (C) 2026 Nekono Nana KAKKO KARI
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

package org.sufficientlysecure.keychain.pgp;


import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

import org.bouncycastle.bcpg.ArmoredInputStream;


/**
 * Reads RFC 4880 cleartext signed message bodies and derives both the display/output body
 * and the canonicalized bytes used for signature verification from the same line reader.
 */
final class CleartextSignatureReader {
    private static final byte[] CRLF = new byte[] { '\r', '\n' };
    private static final byte[] LINE_SEPARATOR = System.getProperty("line.separator").getBytes();

    static final class Result {
        private final byte[] clearText;
        private final byte[] canonicalSignatureData;

        private Result(byte[] clearText, byte[] canonicalSignatureData) {
            this.clearText = clearText;
            this.canonicalSignatureData = canonicalSignatureData;
        }

        byte[] getClearText() {
            return clearText;
        }

        byte[] getCanonicalSignatureData() {
            return canonicalSignatureData;
        }
    }

    private CleartextSignatureReader() {
    }

    static Result readClearText(ArmoredInputStream in) throws IOException {
        ByteArrayOutputStream clearTextOut = new ByteArrayOutputStream();
        ByteArrayOutputStream canonicalOut = new ByteArrayOutputStream();
        ByteArrayOutputStream lineOut = new ByteArrayOutputStream();

        boolean firstLine = true;
        int lookAhead = readInputLine(lineOut, in);
        appendLine(lineOut.toByteArray(), clearTextOut, canonicalOut, firstLine);
        firstLine = false;

        while (lookAhead != -1 && in.isClearText()) {
            lookAhead = readInputLine(lineOut, lookAhead, in);
            appendLine(lineOut.toByteArray(), clearTextOut, canonicalOut, firstLine);
            firstLine = false;
        }

        return new Result(clearTextOut.toByteArray(), canonicalOut.toByteArray());
    }

    static byte[] canonicalize(byte[] clearText) throws IOException {
        ByteArrayOutputStream canonicalOut = new ByteArrayOutputStream();
        ByteArrayOutputStream lineOut = new ByteArrayOutputStream();
        InputStream in = new ByteArrayInputStream(clearText);

        boolean firstLine = true;
        int lookAhead = readInputLine(lineOut, in);
        appendSignatureLine(lineOut.toByteArray(), canonicalOut, firstLine);
        firstLine = false;

        while (lookAhead != -1) {
            lookAhead = readInputLine(lineOut, lookAhead, in);
            appendSignatureLine(lineOut.toByteArray(), canonicalOut, firstLine);
            firstLine = false;
        }

        return canonicalOut.toByteArray();
    }

    private static void appendLine(byte[] line, ByteArrayOutputStream clearTextOut,
            ByteArrayOutputStream canonicalOut, boolean firstLine) {
        int lengthWithoutSeparator = getLengthWithoutSeparator(line);
        clearTextOut.write(line, 0, lengthWithoutSeparator);
        clearTextOut.write(LINE_SEPARATOR, 0, LINE_SEPARATOR.length);

        appendSignatureLine(line, canonicalOut, firstLine);
    }

    private static void appendSignatureLine(byte[] line, ByteArrayOutputStream canonicalOut,
            boolean firstLine) {
        if (!firstLine) {
            canonicalOut.write(CRLF, 0, CRLF.length);
        }
        int length = getLengthWithoutWhiteSpace(line);
        if (length > 0) {
            canonicalOut.write(line, 0, length);
        }
    }

    private static int readInputLine(ByteArrayOutputStream bOut, InputStream fIn)
            throws IOException {
        bOut.reset();

        int lookAhead = -1;
        int ch;

        while ((ch = fIn.read()) >= 0) {
            bOut.write(ch);
            if (ch == '\r' || ch == '\n') {
                lookAhead = readPastEOL(bOut, ch, fIn);
                break;
            }
        }

        return lookAhead;
    }

    private static int readInputLine(ByteArrayOutputStream bOut, int lookAhead, InputStream fIn)
            throws IOException {
        bOut.reset();

        int ch = lookAhead;

        do {
            bOut.write(ch);
            if (ch == '\r' || ch == '\n') {
                lookAhead = readPastEOL(bOut, ch, fIn);
                break;
            }
        } while ((ch = fIn.read()) >= 0);

        if (ch < 0) {
            lookAhead = -1;
        }

        return lookAhead;
    }

    private static int readPastEOL(ByteArrayOutputStream bOut, int lastCh, InputStream fIn)
            throws IOException {
        int lookAhead = fIn.read();

        if (lastCh == '\r' && lookAhead == '\n') {
            bOut.write(lookAhead);
            lookAhead = fIn.read();
        }

        return lookAhead;
    }

    private static int getLengthWithoutSeparator(byte[] line) {
        int end = line.length - 1;

        while (end >= 0 && isLineEnding(line[end])) {
            end--;
        }

        return end + 1;
    }

    private static boolean isLineEnding(byte b) {
        return b == '\r' || b == '\n';
    }

    private static int getLengthWithoutWhiteSpace(byte[] line) {
        int end = line.length - 1;

        while (end >= 0 && isWhiteSpace(line[end])) {
            end--;
        }

        return end + 1;
    }

    private static boolean isWhiteSpace(byte b) {
        return b == '\r' || b == '\n' || b == '\t' || b == ' ';
    }
}
