package gamecubeloader.rso;

import ghidra.app.util.bin.BinaryReader;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static gamecubeloader.rso.ModuleHeader.require;

/** The export dictionary shared by a module and an executable's symbol file. */
class ModuleExports {
    static final int ABS = 0xfff1;

    record Export(String name, int section, long value) {}

    final ModuleHeader header;
    final List<Export> exports = new ArrayList<>();

    ModuleExports(BinaryReader reader) throws IOException {
        header = new ModuleHeader(reader);
        reader.setPointerIndex(header.exports.offset());
        for (long i = 0; i < header.exports.size(); i += 16) {
            String name = symbol(reader, header.exportNames, reader.readNextUnsignedInt());
            long value = reader.readNextUnsignedInt();
            long section = reader.readNextUnsignedInt();
            require(reader.readNextInt() == hash(name), "Bad RSO export hash for " + name);
            require(section <= 0xffff && (header.sel || section == ABS ||
                (section < header.sections.length && header.sections[(int) section].size() != 0 &&
                value <= header.sections[(int) section].size())), "Invalid RSO export " + name);
            exports.add(new Export(name, (int) section, value));
        }
    }

    final String symbol(BinaryReader reader, long base, long offset) throws IOException {
        long end = header.stringLimit(base);
        var bytes = new ByteArrayOutputStream();
        for (long pos = base + offset; pos < end && bytes.size() <= 65535; pos++) {
            int ch = reader.readUnsignedByte(pos);
            if (ch == 0) {
                require(bytes.size() != 0, "Empty RSO symbol");
                return bytes.toString(StandardCharsets.UTF_8);
            }
            bytes.write(ch);
        }
        throw new IOException("Invalid or unterminated RSO symbol");
    }

    private static int hash(String name) {
        int hash = 0;
        for (byte ch : name.getBytes(StandardCharsets.UTF_8)) {
            hash = (hash << 4) + (ch & 0xff);
            int high = hash & 0xf0000000;
            hash = (hash ^ (high >>> 24)) & ~high;
        }
        return hash;
    }

}
