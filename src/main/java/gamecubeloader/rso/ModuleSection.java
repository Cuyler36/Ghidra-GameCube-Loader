package gamecubeloader.rso;

/** The low bit of an RSO section's file offset carries the executable flag. */
record ModuleSection(long offset, long size, boolean executable) {
    boolean bss() {
        return offset == 0 && size != 0;
    }

    boolean contains(long position, int width) {
        return offset != 0 && position >= offset && position + width <= offset + size;
    }
}
