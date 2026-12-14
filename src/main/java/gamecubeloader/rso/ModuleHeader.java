package gamecubeloader.rso;

import ghidra.app.util.bin.BinaryReader;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeMap;

/** Reads the on-disk version 1 header shared by RSO modules and SEL export tables. */
public final class ModuleHeader {
    public static final int HEADER_SIZE = 0x58;

    record Table(long offset, long size) {}
    record Entry(String name, int section, long offset) {}

    final ModuleSection[] sections;
    final List<Entry> entries = new ArrayList<>(3);
    final Table internal, external, exports, imports;
    final long exportNames, importNames;
    final int bss;
    final boolean sel;
    final String name;
    private final long length;
    private final TreeMap<Long, Long> ranges = new TreeMap<>();

    public boolean isSel() {
        return sel;
    }

    public static boolean matches(BinaryReader reader) throws IOException {
        return reader.length() >= HEADER_SIZE && reader.readLong(0) == 0 &&
            reader.readUnsignedInt(12) == HEADER_SIZE && reader.readUnsignedInt(24) == 1;
    }

    public ModuleHeader(BinaryReader reader) throws IOException {
        require(matches(reader), "Expected an unlinked RSO v1 header");
        length = reader.length();
        long count = reader.readUnsignedInt(8);
        require(count <= 0xffff, "Too many RSO sections");
        reserve(0, HEADER_SIZE + count * 8, "section table");
        long nameOffset = reader.readUnsignedInt(16);
        long nameSize = reader.readUnsignedInt(20);
        require(nameSize <= 65535 && (nameOffset != 0 || nameSize == 0), "Invalid module name");
        reserve(nameOffset, nameSize, "module name");
        name = nameSize == 0 ? "" : reader.readAsciiString(nameOffset, (int) nameSize);
        sections = new ModuleSection[(int) count];
        int bssIndex = -1;
        boolean empty = true;
        reader.setPointerIndex(HEADER_SIZE);
        for (int i = 0; i < sections.length; i++) {
            long raw = reader.readNextUnsignedInt();
            var section = new ModuleSection(raw & ~1L, reader.readNextUnsignedInt(), (raw & 1) != 0);
            sections[i] = section;
            if (section.size() == 0) {
                continue;
            }
            empty = false;
            if (section.bss()) {
                require(bssIndex == -1, "Multiple RSO BSS sections");
                bssIndex = i;
            } else {
                reserve(section.offset(), section.size(), "section " + i);
            }
        }
        bss = bssIndex;
        sel = empty;
        require(reader.readUnsignedInt(28) == (bss < 0 ? 0 : sections[bss].size()), "RSO BSS size mismatch");
        addEntry(reader, 0, "_prolog");
        addEntry(reader, 1, "_epilog");
        addEntry(reader, 2, "_unresolved");
        internal = table(reader, 0x30, 12, "internal relocations");
        external = table(reader, 0x38, 12, "external relocations");
        exports = table(reader, 0x40, 16, "exports");
        exportNames = reader.readUnsignedInt(0x48);
        imports = table(reader, 0x4c, 12, "imports");
        importNames = reader.readUnsignedInt(0x54);
        require(!sel || (internal.size == 0 && external.size == 0 && imports.size == 0),
            "SEL cannot contain relocations or imports");
    }

    private void addEntry(BinaryReader reader, int index, String name) throws IOException {
        int section = reader.readUnsignedByte(0x20 + index);
        if (section == 0) {
            return;
        }
        long offset = reader.readUnsignedInt(0x24 + index * 4);
        require(section < sections.length && !sections[section].bss() && offset + 4 <= sections[section].size()
            && (offset & 3) == 0, "Invalid RSO entry " + name);
        entries.add(new Entry(name, section, offset));
    }

    private Table table(BinaryReader reader, int pos, int stride, String what) throws IOException {
        var table = new Table(reader.readUnsignedInt(pos), reader.readUnsignedInt(pos + 4));
        require(table.size % stride == 0, "Partial record in " + what);
        reserve(table.offset, table.size, what);
        return table;
    }

    private void reserve(long start, long size, String what) throws IOException {
        if (size == 0) {
            return;
        }
        var previous = ranges.floorEntry(start);
        var next = ranges.ceilingKey(start);
        require(start + size <= length && (previous == null || previous.getValue() <= start) &&
            (next == null || next >= start + size), "Overlapping or truncated RSO " + what);
        ranges.put(start, start + size);
    }

    long stringLimit(long start) throws IOException {
        var previous = ranges.floorEntry(start);
        require(start < length && (previous == null || previous.getValue() <= start),
            "Invalid RSO string table");
        Long end = ranges.ceilingKey(start);
        if (start < importNames && importNames < length && (end == null || importNames < end)) {
            end = importNames;
        }
        return end == null ? length : end;
    }

    static void require(boolean condition, String message) throws IOException {
        if (!condition) {
            throw new IOException(message);
        }
    }
}
