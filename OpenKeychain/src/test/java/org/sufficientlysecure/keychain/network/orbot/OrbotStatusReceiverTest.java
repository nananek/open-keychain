package org.sufficientlysecure.keychain.network.orbot;

import android.content.Context;
import android.content.Intent;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RuntimeEnvironment;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

@RunWith(KeychainTestRunner.class)
public class OrbotStatusReceiverTest {

    @Test
    public void ignoresMissingStatus() {
        Context context = RuntimeEnvironment.getApplication();
        OrbotStatusReceiver receiver = new OrbotStatusReceiver();

        receiver.onReceive(context, new Intent(OrbotHelper.ACTION_STATUS));

        assertFalse(receiver.isTorRunning(context));
    }

    @Test
    public void acceptsValidPortsAndIgnoresInvalidPorts() {
        Context context = RuntimeEnvironment.getApplication();
        OrbotStatusReceiver receiver = new OrbotStatusReceiver();
        Intent intent = new Intent(OrbotHelper.ACTION_STATUS);
        intent.putExtra(OrbotHelper.EXTRA_STATUS, OrbotHelper.STATUS_ON);
        intent.putExtra(OrbotStatusReceiver.EXTRA_PROXY_PORT_HTTP, 8118);
        intent.putExtra(OrbotStatusReceiver.EXTRA_PROXY_PORT_SOCKS, 70000);

        receiver.onReceive(context, intent);

        assertTrue(receiver.isTorRunning(context));
        assertEquals(8118, receiver.getProxyPortHttp(context));
        assertEquals(0, receiver.getProxyPortSocks(context));
    }
}
