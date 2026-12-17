package gamecubeloader.analyzer.dwarf;

import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Decodes big-endian DWARF 1.1 records. References are offsets from the start of
 * {@code .debug}. A sibling points past all children, including the end marker.
 */
final class Dwarf1Reader {
    static final int ARRAY = 1, CLASS = 2, ENTRY_POINT = 3, ENUM = 4, PARAMETER = 5;
    static final int GLOBAL_FUNCTION = 6, GLOBAL = 7, LABEL = 10, BLOCK = 11, LOCAL = 12;
    static final int MEMBER = 13, POINTER = 15, REFERENCE = 16, UNIT = 17;
    static final int STRUCT = 19, FUNCTION = 20, FUNCTION_TYPE = 21, TYPEDEF = 22;
    static final int UNION = 23, VARARGS = 24, BASE = 28, INLINE = 29, MEMBER_POINTER = 31;

    static final int SIBLING = 0x12, LOCATION = 0x23, NAME = 0x38, FUNDAMENTAL = 0x55;
    static final int MODIFIED = 0x63, USER = 0x72, MODIFIED_USER = 0x83, SUBSCRIPT = 0xa3;
    static final int SIZE = 0xb6, BIT_OFFSET = 0xc5, BIT_SIZE = 0xd6, ELEMENTS = 0xf4;
    static final int STATEMENTS = 0x106, LOW_PC = 0x111, HIGH_PC = 0x121, OWNER = 0x142;
    static final int DIRECTORY = 0x1b8, SPECIFICATION = 0x2b2, MANGLED = 0x2008;

    static final int REGISTER = 1, BASE_REGISTER = 2, ADDRESS = 3, CONSTANT = 4, ADD = 7;

    record Entry(int offset, int tag, Map<Integer, Object> attributes, List<Entry> children) {
        int number(int key, int fallback) {
            return attributes.get(key) instanceof Integer value ? value : fallback;
        }

        String text(int key) {
            return attributes.get(key) instanceof String value ? value : "";
        }

        ByteBuffer block(int key) {
            return attributes.get(key) instanceof ByteBuffer value ? value.duplicate() : null;
        }

        String name() {
            return text(NAME);
        }
    }

    record Unit(Entry root, Map<Integer, Entry> entries) {}

    private final ByteBuffer data;
    private final TaskMonitor monitor;

    Dwarf1Reader(byte[] debug, TaskMonitor monitor) {
        this.data = ByteBuffer.wrap(debug);
        this.monitor = monitor;
    }

    int position() {
        return data.position();
    }

    /** Reads one compilation unit at a time to bound memory usage on large linked images. */
    Unit next() throws IOException, CancelledException {
        Entry root = null;
        var entries = new java.util.LinkedHashMap<Integer, Entry>();
        var parents = new ArrayDeque<Entry>();
        int end = data.limit();
        while (data.position() < end) {
            monitor.checkCancelled();
            int offset = data.position();
            if (end - offset < 4) {
                while (data.position() < end) {
                    if (data.get() != 0) {
                        throw new IOException("Truncated record at " + offset);
                    }
                }
                break;
            }
            int size = data.getInt();
            if (size == 0) {
                data.position(end);
                break;
            }
            if (size < 4 || size > end - offset) {
                throw new IOException("Invalid record length at 0x" + Integer.toHexString(offset));
            }
            ByteBuffer record = take(data, size - 4);
            int tag = size < 6 ? 0 : u16(record);
            while (!parents.isEmpty() && parents.peek().number(SIBLING, end) <= offset) {
                parents.pop();
            }
            if (tag == 0) {
                if (size == 4 && !parents.isEmpty()) {
                    parents.pop();
                }
                continue;
            }
            if (tag == UNIT && root != null) {
                data.position(offset);
                break;
            }
            if (root == null && tag != UNIT) {
                continue;
            }
            var entry = new Entry(offset, tag, new HashMap<>(), new ArrayList<>());
            while (record.hasRemaining()) {
                int key = u16(record);
                Object value = switch (key & 15) {
                    case 1, 2, 6 -> record.getInt();
                    case 3 -> take(record, u16(record));
                    case 4 -> take(record, record.getInt());
                    case 5 -> u16(record);
                    case 7 -> record.getLong();
                    case 8 -> string(record);
                    default -> throw new IOException("Unknown attribute form 0x" + Integer.toHexString(key));
                };
                entry.attributes.put(key, value);
            }
            int sibling = entry.number(SIBLING, end);
            if (sibling < data.position() || sibling > end) {
                throw new IOException("Invalid sibling at 0x" + Integer.toHexString(offset));
            }
            if (root == null) {
                root = entry;
                end = sibling;
            } else if (!parents.isEmpty()) {
                parents.peek().children.add(entry);
            }
            entries.put(offset, entry);
            if (sibling > data.position() && (entry.attributes.containsKey(SIBLING) ||
                    switch (tag) {
                        case UNIT, CLASS, STRUCT, UNION, FUNCTION, GLOBAL_FUNCTION, FUNCTION_TYPE,
                                BLOCK, INLINE -> true;
                        default -> false;
                    })) {
                parents.push(entry);
            }
        }
        return root == null ? null : new Unit(root, entries);
    }

    static ByteBuffer take(ByteBuffer buffer, int count) throws IOException {
        if (count < 0 || count > buffer.remaining()) {
            throw new IOException("Truncated DWARF block");
        }
        ByteBuffer result = buffer.slice(buffer.position(), count);
        buffer.position(buffer.position() + count);
        return result;
    }

    static int u16(ByteBuffer buffer) {
        return Short.toUnsignedInt(buffer.getShort());
    }

    static String string(ByteBuffer buffer) throws IOException {
        int start = buffer.position();
        while (buffer.hasRemaining()) {
            if (buffer.get() == 0) {
                return new String(buffer.array(), buffer.arrayOffset() + start,
                    buffer.position() - start - 1, StandardCharsets.ISO_8859_1);
            }
        }
        throw new IOException("Unterminated DWARF string");
    }
}
