package gamecubeloader.analyzer.dwarf;

import ghidra.framework.store.LockException;
import ghidra.program.database.sourcemap.SourceFile;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Map;

import static gamecubeloader.analyzer.dwarf.Dwarf1Reader.*;

/** Converts consecutive statement offsets to half-open ranges in Ghidra's source map. */
final class Dwarf1Lines {
    private final Program program;
    private final ByteBuffer section;

    Dwarf1Lines(Program program, byte[] bytes) {
        this.program = program;
        this.section = ByteBuffer.wrap(bytes);
    }

    private static String path(Entry unit) {
        String name = unit.name().replace('\\', '/');
        if (!name.startsWith("/") && !name.matches("^[A-Za-z]:/.*")) {
            name = unit.text(DIRECTORY).replace('\\', '/') + "/" + name;
        }
        var parts = new ArrayDeque<String>();
        for (String part : name.split("/")) {
            if (part.equals("..")) {
                parts.pollLast();
            } else if (!part.isEmpty() && !part.equals(".")) {
                parts.addLast(part);
            }
        }
        return "/" + String.join("/", parts);
    }

    int apply(Unit compilation, Map<Integer, Integer> sizes, TaskMonitor monitor) throws IOException, CancelledException,
            LockException, AddressOverflowException {
        Entry unit = compilation.root();
        int offset = unit.number(STATEMENTS, -1);
        if (offset < 0 || section.limit() == 0 || unit.name().isBlank()) {
            return 0;
        }
        if (offset > section.limit() - 8) {
            throw new IOException("Invalid statement list offset");
        }
        section.position(offset);
        int size = section.getInt();
        if (size < 8 || (size - 8) % 10 != 0) {
            throw new IOException("Invalid statement list size");
        }
        ByteBuffer rows = take(section, size - 4);
        long base = Integer.toUnsignedLong(rows.getInt());
        long limit = 0x100000000L;
        for (Entry entry : compilation.entries().values()) {
            if (entry.tag() != FUNCTION && entry.tag() != GLOBAL_FUNCTION) {
                continue;
            }
            int low = entry.number(LOW_PC, 0);
            Integer linked = sizes.get(low);
            if (linked != null && low + linked != entry.number(HIGH_PC, 0)) {
                // Line offsets after a shortened function may still refer to the old layout.
                limit = Math.min(limit, Integer.toUnsignedLong(low));
            }
        }
        var manager = program.getSourceFileManager();
        var file = new SourceFile(path(unit));
        int previousLine = 0;
        long previous = 0;
        int count = 0;
        while (rows.hasRemaining()) {
            monitor.checkCancelled();
            int line = rows.getInt();
            rows.getShort();
            long current = base + Integer.toUnsignedLong(rows.getInt());
            if (previousLine > 0 && previous < current && current <= limit) {
                var start = program.getAddressFactory().getDefaultAddressSpace().getAddress(previous);
                var end = start.addNoWrap(current - previous - 1);
                var block = program.getMemory().getBlock(start);
                if (block != null && block.isExecute() && block.contains(end) &&
                        !manager.intersectsSourceMapEntry(new AddressSet(start, end))) {
                    if (count == 0) {
                        manager.addSourceFile(file);
                    }
                    manager.addSourceMapEntry(file, previousLine, start, current - previous);
                    ++count;
                }
            }
            if (line == 0) {
                break;
            }
            previousLine = line;
            previous = current;
        }
        return count;
    }
}
