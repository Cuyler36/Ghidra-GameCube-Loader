package gamecubeloader.analyzer.dwarf;

import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.bin.FileBytesProvider;
import ghidra.app.util.bin.format.elf.ElfConstants;
import ghidra.app.util.bin.format.elf.ElfException;
import ghidra.app.util.bin.format.elf.ElfHeader;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;

import java.io.File;
import java.io.IOException;
import java.nio.file.AccessMode;
import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.Map;

/** Loads linked PowerPC debug records even when the ELF loader omits non-allocated sections. */
record Dwarf1Sections(byte[] debug, byte[] lines, Map<Integer, Integer> sizes) {
    /** Linked debug sections already contain final addresses. Only section headers are needed. */
    private static final class SectionHeaders extends ElfHeader {
        SectionHeaders(ByteProvider input, MessageLog log) throws ElfException {
            super(input, log::appendMsg);
        }

        void readHeaders() throws IOException {
            parseSectionHeaders();
        }
    }

    private static final int MAX_SIZE = 256 * 1024 * 1024;

    static Dwarf1Sections load(Program program, File file, MessageLog log)
            throws IOException, ElfException, MemoryAccessException {
        if (file != null && !file.getPath().isBlank()) {
            try (var input = new FileByteProvider(file, null, AccessMode.READ)) {
                var result = fromElf(input, log);
                if (result == null) {
                    throw new IOException("Selected file has no linked PowerPC DWARF 1 .debug section");
                }
                return result;
            }
        }
        for (var bytes : program.getMemory().getAllFileBytes()) {
            try (var input = new FileBytesProvider(bytes)) {
                if (input.length() >= 4 && input.readByte(0) == 0x7f && input.readByte(1) == 'E' &&
                        input.readByte(2) == 'L' && input.readByte(3) == 'F') {
                    var result = fromElf(input, log);
                    if (result != null) {
                        return result;
                    }
                }
            }
        }
        var debug = program.getMemory().getBlock(".debug");
        if (debug == null || !debug.isInitialized()) {
            return null;
        }
        return new Dwarf1Sections(read(debug), read(program.getMemory().getBlock(".line")), Map.of());
    }

    private static Dwarf1Sections fromElf(ByteProvider input, MessageLog log) throws IOException, ElfException {
        var elf = new SectionHeaders(input, log);
        if (!elf.is32Bit() || !elf.isBigEndian() || elf.e_machine() != ElfConstants.EM_PPC ||
                elf.e_type() != ElfConstants.ET_EXEC) {
            return null;
        }
        elf.readHeaders();
        if (elf.getSection(".debug") == null) {
            return null;
        }
        return new Dwarf1Sections(read(elf, ".debug"), read(elf, ".line"), functionSizes(elf));
    }

    /**
     * Records the final extent of each linked ELF32 function. The linker may
     * shorten code while leaving the original high PC in a debug record.
     */
    private static Map<Integer, Integer> functionSizes(ElfHeader elf) throws IOException {
        ByteBuffer symbols = ByteBuffer.wrap(read(elf, ".symtab"));
        Map<Integer, Integer> result = new HashMap<>();
        while (symbols.remaining() >= 16) {
            symbols.getInt();
            int address = symbols.getInt();
            int size = symbols.getInt();
            int type = symbols.get() & 15;
            symbols.get();
            int index = Short.toUnsignedInt(symbols.getShort());
            if (index != 0 && type == 2 && size > 0 && address != 0) {
                result.merge(address, size, Math::min);
            }
        }
        return result;
    }

    private static int length(long size) throws IOException {
        if (size < 0 || size > MAX_SIZE) {
            throw new IOException("Invalid DWARF section length " + size);
        }
        return (int) size;
    }

    private static byte[] read(ElfHeader elf, String name) throws IOException {
        var section = elf.getSection(name);
        if (section == null) {
            return new byte[0];
        }
        return elf.getByteProvider().readBytes(section.getOffset(), length(section.getSize()));
    }

    private static byte[] read(MemoryBlock block) throws MemoryAccessException, IOException {
        if (block == null || !block.isInitialized()) {
            return new byte[0];
        }
        byte[] data = new byte[length(block.getSize())];
        if (block.getBytes(block.getStart(), data) != data.length) {
            throw new IOException("Incomplete section " + block.getName());
        }
        return data;
    }
}
