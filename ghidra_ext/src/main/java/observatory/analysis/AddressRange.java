package observatory.analysis;

/**
 * Closed unsigned 32-bit address interval [start, end] for Flash, RAM, and MMIO regions.
 */
public record AddressRange(long start, long end) {

    public AddressRange {
        if (start < 0 || end < start || end > 0xFFFF_FFFFL) {
            throw new IllegalArgumentException(
                String.format("Invalid 32-bit address range: [0x%X, 0x%X]", start, end)
            );
        }
    }

    public static AddressRange ofSize(long base, long size) {
        if (size <= 0) {
            throw new IllegalArgumentException("Region size must be positive: " + size);
        }
        return new AddressRange(base, base + size - 1L);
    }

    public boolean contains(long address) {
        long unsigned = address & 0xFFFF_FFFFL;
        return unsigned >= start && unsigned <= end;
    }

    public long size() {
        return (end - start) + 1L;
    }
}
