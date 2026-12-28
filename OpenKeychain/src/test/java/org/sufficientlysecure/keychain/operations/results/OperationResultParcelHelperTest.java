package org.sufficientlysecure.keychain.operations.results;

import android.os.Parcel;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.sufficientlysecure.keychain.KeychainTestRunner;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

@RunWith(KeychainTestRunner.class)
public class OperationResultParcelHelperTest {
    @Test
    public void nullableParcelHelpersRoundTrip() {
        Parcel parcel = Parcel.obtain();
        try {
            byte[] data = new byte[] { 1, 2, 3 };
            OperationResult.writeNullableLong(parcel, 42L);
            OperationResult.writeNullableLong(parcel, null);
            OperationResult.writeNullableByteArray(parcel, data);
            OperationResult.writeNullableByteArray(parcel, null);
            parcel.setDataPosition(0);

            assertEquals(Long.valueOf(42L), OperationResult.readNullableLong(parcel));
            assertNull(OperationResult.readNullableLong(parcel));
            assertArrayEquals(data, OperationResult.readNullableByteArray(parcel));
            assertNull(OperationResult.readNullableByteArray(parcel));
        } finally {
            parcel.recycle();
        }
    }
}
