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

package org.sufficientlysecure.keychain.keyimport;

import java.io.IOException;
import java.net.Proxy;
import java.net.URL;
import java.nio.charset.Charset;
import java.nio.charset.UnsupportedCharsetException;
import java.util.regex.Matcher;

import androidx.annotation.Nullable;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.sufficientlysecure.keychain.network.OkHttpClientFactory;
import org.sufficientlysecure.keychain.pgp.PgpHelper;
import timber.log.Timber;

final class KeyserverHttpHelper {
    private static final Charset UTF_8 = Charset.forName("utf-8");

    private KeyserverHttpHelper() {
    }

    static Response executeRequest(URL url, Request request, Proxy proxy, boolean followRedirects)
            throws IOException {
        OkHttpClient client = followRedirects
                ? OkHttpClientFactory.getClientPinnedIfAvailableWithRedirects(url, proxy)
                : OkHttpClientFactory.getClientPinnedIfAvailable(url, proxy);
        return client.newCall(request).execute();
    }

    static String readResponseBodyAsUtf8(Response response) throws IOException {
        String responseBody;
        ResponseBody body = response.body();
        if (body == null) {
            throw new IOException("Response from keyserver was empty");
        }
        try {
            MediaType mediaType = body.contentType();
            Charset charset = mediaType != null ? mediaType.charset(UTF_8) : UTF_8;
            if (charset == null) {
                charset = UTF_8;
            }
            responseBody = new String(body.bytes(), charset);
        } catch (UnsupportedCharsetException e) {
            responseBody = new String(body.bytes(), UTF_8);
        }

        return responseBody;
    }

    static String extractArmoredPublicKey(@Nullable String data)
            throws KeyserverClient.QueryFailedException {
        if (data == null) {
            throw new KeyserverClient.QueryFailedException("data is null");
        }

        Matcher matcher = PgpHelper.PGP_PUBLIC_KEY.matcher(data);
        if (matcher.find()) {
            return matcher.group(1);
        }
        throw new KeyserverClient.QueryFailedException("data is null");
    }

    static String proxySuffix(Proxy proxy) {
        return proxy == Proxy.NO_PROXY ? "" : " Using proxy " + proxy;
    }

    static KeyserverClient.QueryFailedException connectionFailed(
            String serviceName, Proxy proxy, IOException e, String logMessage) {
        Timber.e(e, logMessage);
        return new KeyserverClient.QueryFailedException(
                "Cannot connect to " + serviceName + ". Check your Internet connection!"
                        + proxySuffix(proxy));
    }
}
