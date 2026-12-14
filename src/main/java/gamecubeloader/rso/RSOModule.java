package gamecubeloader.rso;

import ghidra.app.util.bin.BinaryReader;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static gamecubeloader.rso.ModuleHeader.require;

/** Decodes RSO records without retaining ownership of the loader's byte provider. */
final class RSOModule extends ModuleExports {
    record Relocation(long offset, int id, int type, long addend) {}

    final List<String> imports = new ArrayList<>();
    final List<Relocation> internal;
    final List<Relocation> external;

    RSOModule(BinaryReader reader) throws IOException {
        super(reader);
        reader.setPointerIndex(header.imports.offset());
        long nextName = 0;
        for (long i = 0; i < header.imports.size(); i += 12) {
            long offset = reader.readNextUnsignedInt();
            require(offset == nextName, "Invalid RSO import name offset");
            String name = symbol(reader, header.importNames, offset);
            nextName += name.getBytes(StandardCharsets.UTF_8).length + 1L;
            imports.add(name);
            // Runtime address and first-relocation hint. The ID on each record is authoritative.
            reader.readNextLong();
        }
        internal = relocations(reader, header.internal, false);
        external = relocations(reader, header.external, true);
    }

    private List<Relocation> relocations(BinaryReader reader, ModuleHeader.Table table, boolean external)
            throws IOException {
        var result = new ArrayList<Relocation>();
        reader.setPointerIndex(table.offset());
        for (long i = 0; i < table.size(); i += 12) {
            long offset = reader.readNextUnsignedInt();
            int info = reader.readNextInt();
            int id = info >>> 8;
            int type = info & 0xff;
            long addend = reader.readNextUnsignedInt();
            if (type == 0) {
                continue;
            }
            if (external) {
                require(id < imports.size(), "Invalid RSO import ID " + id);
            } else {
                require(id < header.sections.length && header.sections[id].size() > 0,
                    "Invalid RSO target section " + id);
            }
            int width = RSORelocator.width(type);
            boolean valid = false;
            for (var section : header.sections) {
                if (section.contains(offset, width)) {
                    valid = true;
                    break;
                }
            }
            require(valid, "RSO relocation outside section at 0x" + Long.toHexString(offset));
            result.add(new Relocation(offset, id, type, addend));
        }
        return result;
    }
}
