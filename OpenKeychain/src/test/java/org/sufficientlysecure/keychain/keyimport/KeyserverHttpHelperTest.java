package org.sufficientlysecure.keychain.keyimport;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Proxy;

import okhttp3.MediaType;
import okhttp3.Protocol;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.ResponseBody;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.fail;

@RunWith(KeychainTestRunner.class)
public class KeyserverHttpHelperTest {
    private static final String PUBLIC_KEY_BLOCK =
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nABC\n-----END PGP PUBLIC KEY BLOCK-----";

    @Test
    public void extractArmoredPublicKeyReturnsKeyBlockFromResponse() throws Exception {
        String response = "some header\n" + PUBLIC_KEY_BLOCK + "\nsome footer";

        assertEquals(PUBLIC_KEY_BLOCK, KeyserverHttpHelper.extractArmoredPublicKey(response));
    }

    @Test
    public void extractArmoredPublicKeyRejectsMissingData() throws Exception {
        assertExtractFailed(null);
        assertExtractFailed("no key here");
    }

    @Test
    public void readResponseBodyAsUtf8DecodesBody() throws Exception {
        Response response = new Response.Builder()
                .request(new Request.Builder().url("https://example.com").build())
                .protocol(Protocol.HTTP_1_1)
                .code(200)
                .message("OK")
                .body(ResponseBody.create(MediaType.parse("text/plain; charset=utf-8"), "hello"))
                .build();

        assertEquals("hello", KeyserverHttpHelper.readResponseBodyAsUtf8(response));
    }

    @Test(expected = IOException.class)
    public void readResponseBodyAsUtf8RejectsEmptyBody() throws Exception {
        Response response = new Response.Builder()
                .request(new Request.Builder().url("https://example.com").build())
                .protocol(Protocol.HTTP_1_1)
                .code(200)
                .message("OK")
                .build();

        KeyserverHttpHelper.readResponseBodyAsUtf8(response);
    }

    @Test
    public void connectionFailedBuildsServiceSpecificMessage() {
        Proxy proxy = new Proxy(
                Proxy.Type.HTTP, InetSocketAddress.createUnresolved("proxy.example", 8080));

        KeyserverClient.QueryFailedException noProxy = KeyserverHttpHelper.connectionFailed(
                "Facebook", Proxy.NO_PROXY, new IOException(), "log");
        assertEquals("Cannot connect to Facebook. Check your Internet connection!",
                noProxy.getMessage());

        KeyserverClient.QueryFailedException withProxy = KeyserverHttpHelper.connectionFailed(
                "Web Key Directory", proxy, new IOException(), "log");
        assertEquals("Cannot connect to Web Key Directory. Check your Internet connection!"
                + " Using proxy " + proxy, withProxy.getMessage());
    }

    private static void assertExtractFailed(String data) throws Exception {
        try {
            KeyserverHttpHelper.extractArmoredPublicKey(data);
            fail("expected QueryFailedException");
        } catch (KeyserverClient.QueryFailedException e) {
            assertEquals("data is null", e.getMessage());
        }
    }
}
