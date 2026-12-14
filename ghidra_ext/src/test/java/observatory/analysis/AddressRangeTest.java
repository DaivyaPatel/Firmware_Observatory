package observatory.analysis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class AddressRangeTest {

    @Test
    void containsChecksInclusiveBounds() {
        AddressRange mmio = AddressRange.ofSize(0x4000_0000L, 0x2000_0000L);
        assertTrue(mmio.contains(0x4000_0000L));
        assertTrue(mmio.contains(0x4001_1004L));
        assertTrue(mmio.contains(0x5FFF_FFFFL));
        assertFalse(mmio.contains(0x3FFF_FFFFL));
        assertFalse(mmio.contains(0x6000_0000L));
        assertEquals(0x2000_0000L, mmio.size());
    }

    @Test
    void rejectsAddressesOutsideUnsigned32BitSpace() {
        AddressRange full = AddressRange.ofSize(0, 0x1_0000_0000L);
        assertFalse(full.contains(-1L));
        assertFalse(full.contains(0x1_0000_0000L));
        assertFalse(full.contains(Long.MAX_VALUE));
        assertTrue(full.contains(0xFFFF_FFFFL));
    }

    @Test
    void rejectsInvalidBoundsOrNonPositiveSize() {
        assertThrows(IllegalArgumentException.class, () -> new AddressRange(0x2000L, 0x1000L));
        assertThrows(IllegalArgumentException.class, () -> AddressRange.ofSize(0x0800_0000L, 0L));
    }
}
