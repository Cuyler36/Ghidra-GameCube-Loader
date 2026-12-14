package gamecubeloader.analyzer.dwarf;

import ghidra.program.model.data.*;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;

import static gamecubeloader.analyzer.dwarf.Dwarf1Reader.*;

/**
 * Resolves CodeWarrior type references within a compilation unit. Aggregates are
 * registered before their fields so pointers can refer back to their enclosing type.
 */
final class Dwarf1Types {
    private static final CategoryPath CATEGORY = new CategoryPath("/DWARF1");
    private final DataTypeManager manager;
    private final Unit unit;
    private final Map<String, String> layouts;
    private final Dwarf1TemplateNames templates;
    private final BiConsumer<Entry, String> warning;
    private final Map<Integer, DataType> types = new HashMap<>();
    private final Map<Integer, DataType> previous;
    private final Set<Integer> active = new HashSet<>();

    Dwarf1Types(DataTypeManager manager, Unit unit, Map<Integer, DataType> previous,
            Map<String, String> layouts, Dwarf1TemplateNames templates, BiConsumer<Entry, String> warning) {
        this.manager = manager;
        this.unit = unit;
        this.layouts = layouts;
        this.templates = templates;
        this.previous = previous;
        this.warning = warning;
    }

    void install(TaskMonitor monitor) throws CancelledException {
        var definitions = new ArrayList<Entry>();
        for (Entry entry : unit.entries().values()) {
            monitor.checkCancelled();
            switch (entry.tag()) {
                case STRUCT, CLASS, UNION, ENUM, TYPEDEF -> {
                    DataType type = resolve(entry.offset());
                    if (type != DataType.DEFAULT) {
                        definitions.add(entry);
                    }
                }
            }
        }
        for (Entry entry : definitions) {
            monitor.checkCancelled();
            try {
                var type = manager.resolve(types.get(entry.offset()), DataTypeConflictHandler.DEFAULT_HANDLER);
                previous.put(entry.offset(), type);
                types.put(entry.offset(), type);
            } catch (IllegalArgumentException ex) {
                warning.accept(entry, ex.toString());
                types.put(entry.offset(), DataType.DEFAULT);
            }
        }
    }

    DataType resolve(int offset) {
        DataType known = types.get(offset);
        if (known != null) {
            return known;
        }
        Entry entry = unit.entries().get(offset);
        if (entry == null) {
            return previous.getOrDefault(offset, DataType.DEFAULT);
        }
        if (active.size() >= 128 || !active.add(offset)) {
            return DataType.DEFAULT;
        }
        String name = entry.name().isBlank() ? "anonymous_" + Integer.toHexString(offset) : entry.name();
        try {
            DataType value = switch (entry.tag()) {
                case CLASS, STRUCT, UNION -> aggregate(entry, name);
                case ENUM -> enumeration(entry, name);
                case TYPEDEF -> new TypedefDataType(CATEGORY, name, typeOf(entry), manager);
                case POINTER, REFERENCE -> pointer(typeOf(entry));
                case MEMBER_POINTER -> memberPointer(entry);
                case ARRAY -> array(entry.block(SUBSCRIPT));
                case FUNCTION_TYPE -> prototype(entry, name);
                default -> DataType.DEFAULT;
            };
            types.put(offset, value);
            return value;
        } catch (IOException | IllegalArgumentException | java.nio.BufferUnderflowException ex) {
            warning.accept(entry, "Invalid type " + name + " (" + ex + ")");
            types.put(offset, DataType.DEFAULT);
            return DataType.DEFAULT;
        } finally {
            active.remove(offset);
        }
    }

    DataType typeOf(Entry entry) {
        if (entry.attributes().containsKey(FUNDAMENTAL)) {
            return fundamental(entry.number(FUNDAMENTAL, -1));
        }
        if (entry.attributes().containsKey(USER)) {
            return resolve(entry.number(USER, -1));
        }
        if (entry.attributes().containsKey(MODIFIED_USER)) {
            return modified(entry.block(MODIFIED_USER), true);
        }
        if (entry.attributes().containsKey(MODIFIED)) {
            return modified(entry.block(MODIFIED), false);
        }
        return VoidDataType.dataType;
    }

    private DataType pointer(DataType target) {
        return new PointerDataType(target, 4, manager);
    }

    private DataType modified(ByteBuffer bytes, boolean user) {
        int end = bytes.limit() - (user ? 4 : 2);
        if (end < 0 || end > 64) {
            return DataType.DEFAULT;
        }
        bytes.position(end);
        DataType result = user ? resolve(bytes.getInt()) : fundamental(u16(bytes));
        for (int index = end - 1; index >= 0; --index) {
            switch (bytes.get(index)) {
                case 1, 2 -> result = pointer(result);
                case 3, 4 -> { }
                default -> { return DataType.DEFAULT; }
            }
        }
        return result;
    }

    private DataType fundamental(int code) {
        return switch (code) {
            case 0 -> new WideChar16DataType(manager);
            case 1 -> CharDataType.dataType;
            case 2 -> SignedCharDataType.dataType;
            case 3 -> UnsignedCharDataType.dataType;
            case 4, 5 -> ShortDataType.dataType;
            case 6 -> UnsignedShortDataType.dataType;
            case 7, 8 -> IntegerDataType.dataType;
            case 9 -> UnsignedIntegerDataType.dataType;
            case 10, 11 -> LongDataType.dataType;
            case 12 -> UnsignedLongDataType.dataType;
            case 13 -> pointer(VoidDataType.dataType);
            case 14 -> FloatDataType.dataType;
            case 15 -> DoubleDataType.dataType;
            case 16 -> LongDoubleDataType.dataType;
            case 20 -> VoidDataType.dataType;
            case 21 -> BooleanDataType.dataType;
            case 0x8008, 0x8108 -> LongLongDataType.dataType;
            case 0x8208 -> UnsignedLongLongDataType.dataType;
            case 0xac00 -> new ArrayDataType(FloatDataType.dataType, 2, 4, manager);
            default -> DataType.DEFAULT;
        };
    }

    /** The PowerPC EABI encodes a member function as three words and a data member as one. */
    private DataType memberPointer(Entry entry) {
        Entry target = unit.entries().get(entry.number(USER, -1));
        if (target == null || target.tag() != FUNCTION_TYPE) {
            return new TypedefDataType(CATEGORY, "MemberDataOffset", IntegerDataType.dataType, manager);
        }
        var result = new StructureDataType(CATEGORY, "MemberFunctionPointer", 12, manager);
        result.replaceAtOffset(0, IntegerDataType.dataType, 4, "thisAdjustment", null);
        result.replaceAtOffset(4, IntegerDataType.dataType, 4, "vtableOffset", null);
        result.replaceAtOffset(8, UnsignedIntegerDataType.dataType, 4, "functionOrOffset", null);
        return result;
    }

    private DataType prototype(Entry entry, String name) {
        var result = new FunctionDefinitionDataType(CATEGORY, name, manager);
        types.put(entry.offset(), result);
        result.setReturnType(typeOf(entry));
        var args = new ArrayList<ParameterDefinition>();
        for (Entry child : entry.children()) {
            if (child.tag() == PARAMETER) {
                args.add(new ParameterDefinitionImpl(child.name(), typeOf(child), null));
            } else if (child.tag() == VARARGS) {
                result.setVarArgs(true);
            }
        }
        result.setArguments(args.toArray(ParameterDefinition[]::new));
        return result;
    }

    private DataType array(ByteBuffer data) throws IOException {
        if (data == null) {
            return DataType.DEFAULT;
        }
        var dimensions = new ArrayList<Integer>();
        while (data.hasRemaining()) {
            int format = Byte.toUnsignedInt(data.get());
            if (format == 8) {
                DataType type = switch (u16(data)) {
                    case FUNDAMENTAL -> fundamental(u16(data));
                    case USER -> resolve(data.getInt());
                    case MODIFIED -> modified(take(data, u16(data)), false);
                    case MODIFIED_USER -> modified(take(data, u16(data)), true);
                    default -> throw new IOException("Invalid array element");
                };
                for (int i = dimensions.size() - 1; i >= 0; --i) {
                    int count = dimensions.get(i);
                    if (type.getLength() <= 0 || (long) count * type.getLength() > Integer.MAX_VALUE) {
                        throw new IOException("Invalid array size");
                    }
                    type = new ArrayDataType(type, count, type.getLength(), manager);
                }
                return type;
            }
            if ((format != 0 && format != 4) || dimensions.size() >= 32) {
                throw new IOException("Unsupported subscript format " + format);
            }
            take(data, format == 0 ? 2 : 4);
            int lower = data.getInt();
            long count = (long) data.getInt() - lower + 1;
            if (count < 0 || count > Integer.MAX_VALUE) {
                throw new IOException("Invalid array bounds");
            }
            dimensions.add((int) count);
        }
        throw new IOException("Missing array element");
    }

    /** The list stores four-byte constants independently of the enum storage width. */
    private DataType enumeration(Entry entry, String name) throws IOException {
        int size = entry.number(SIZE, 4);
        var result = new EnumDataType(CATEGORY, name, size, manager);
        ByteBuffer data = entry.block(ELEMENTS);
        while (data != null && data.hasRemaining()) {
            int value = data.getInt();
            String key = string(data);
            result.add(key, value);
        }
        return result;
    }

    /**
     * Some CodeWarrior builds emit only the unqualified template name. Distinguish
     * concrete layouts before Ghidra tries to merge a nested type with its parent.
     */
    private String aggregateName(Entry entry, String name, int length) {
        if (length == 0) {
            return name;
        }
        String shape = layout(unit, entry, length);
        String first = layouts.putIfAbsent(name, shape);
        return first == null || first.equals(shape) ? name : name + "_" + Integer.toHexString(shape.hashCode());
    }

    static String layout(Unit unit, Entry entry, int length) {
        StringBuilder layout = new StringBuilder().append(entry.tag()).append(':').append(length);
        for (Entry child : entry.children()) {
            if (child.tag() != MEMBER && child.tag() != BASE) {
                continue;
            }
            layout.append('|').append(child.name()).append(':').append(child.number(FUNDAMENTAL, -1))
                .append(':').append(child.number(BIT_SIZE, -1)).append(':').append(child.number(BIT_OFFSET, -1));
            var location = child.block(LOCATION);
            var modifiers = child.block(MODIFIED);
            layout.append(':').append(location == null ? 0 : location.hashCode())
                .append(':').append(modifiers == null ? 0 : modifiers.hashCode());
            int ref = child.number(USER, -1);
            var indirect = child.block(MODIFIED_USER);
            if (indirect != null && indirect.remaining() >= 4) {
                ref = indirect.getInt(indirect.limit() - 4);
                indirect.limit(indirect.limit() - 4);
                layout.append(':').append(indirect.hashCode());
            }
            Entry target = unit.entries().get(ref);
            if (target != null) {
                layout.append(':').append(target.name()).append(':').append(target.number(SIZE, -1));
            }
        }
        return layout.toString();
    }

    private DataType aggregate(Entry entry, String name) {
        int length = entry.number(SIZE, 0);
        if (length < 0 || length > 0x10000000) {
            throw new IllegalArgumentException("Invalid aggregate size");
        }
        String owner = templates.lookup(unit, entry);
        name = owner != null && owner.startsWith(name + "<") ? owner : aggregateName(entry, name, length);
        CategoryPath path = length == 0 ? new CategoryPath(CATEGORY, "Declarations") : CATEGORY;
        Composite result = entry.tag() == UNION ? new UnionDataType(path, name, manager)
                : new StructureDataType(path, name, length, manager);
        types.put(entry.offset(), result);
        for (Entry member : entry.children()) {
            if (member.tag() != MEMBER && member.tag() != BASE) {
                continue;
            }
            try {
                addMember(result, member, length);
            } catch (InvalidDataTypeException | IllegalArgumentException | IndexOutOfBoundsException ex) {
                warning.accept(member, "Invalid field in " + name + " (" + ex + ")");
            }
        }
        if (result instanceof Union && length > result.getLength()) {
            result.add(new ArrayDataType(Undefined1DataType.dataType, length, 1, manager), "_storage", null);
        }
        return result;
    }

    private void addMember(Composite result, Entry member, int length) throws InvalidDataTypeException {
        DataType type = typeOf(member);
        if (type == DataType.DEFAULT || type.getLength() <= 0 || type == result) {
            warning.accept(member, "Unresolved member type");
            return;
        }
        String name = member.tag() == BASE ? "base_" + type.getName() : member.name();
        int bits = member.number(BIT_SIZE, -1);
        if (result instanceof Union union) {
            if (bits > 0) {
                union.addBitField(type, bits, name, null);
            } else {
                union.add(type, name, null);
            }
            return;
        }
        ByteBuffer location = member.block(LOCATION);
        if (location == null || location.remaining() < 5 || location.get() != CONSTANT) {
            return;
        }
        int offset = location.getInt();
        if (location.hasRemaining() && (location.remaining() != 1 || location.get() != ADD)) {
            return;
        }
        Structure struct = (Structure) result;
        if (offset < 0 || offset >= length) {
            return;
        }
        if (bits > 0) {
            int start = member.number(BIT_OFFSET, 0);
            if (start < 0 || bits > 64 || start > 64 || start + bits > type.getLength() * 8) {
                return;
            }
            int width = (start % 8 + bits + 7) / 8;
            int at = offset + start / 8;
            if (at + width <= length) {
                struct.insertBitFieldAt(at, width, width * 8 - start % 8 - bits, type, bits, name, null);
            }
        } else if (bits < 0 && type.getLength() <= length - offset) {
            var first = struct.getComponentContaining(offset);
            if (first != null && first.getDataType() != DataType.DEFAULT && first.getOffset() == offset) {
                overlay(struct, offset, type, name);
            } else {
                struct.replaceAtOffset(offset, type, type.getLength(), name, null);
            }
        }
    }

    /** Recovers a flattened anonymous union when a later member spans earlier fields. */
    private void overlay(Structure parent, int offset, DataType type, String name)
            throws InvalidDataTypeException {
        int length = type.getLength();
        String base = parent.getName() + "_" + Integer.toHexString(offset);
        var path = new CategoryPath(CATEGORY, "Overlays");
        var first = parent.getComponentContaining(offset);
        if (first.getDataType() instanceof UnionDataType existing &&
                existing.getCategoryPath().equals(path) && existing.getName().equals(base + "_union")) {
            parent.clearAtOffset(offset);
            existing.add(type, name, null);
            parent.replaceAtOffset(offset, existing, existing.getLength(), null, null);
            return;
        }
        var fields = new StructureDataType(path, base + "_fields", length, manager);
        var offsets = new ArrayList<Integer>();
        for (var field : parent.getDefinedComponents()) {
            int start = field.getOffset();
            if (start < offset || start >= offset + length) {
                continue;
            }
            if (field.getEndOffset() >= offset + length) {
                throw new IllegalArgumentException("Partial field overlap");
            }
            if (field.getDataType() instanceof BitFieldDataType bits) {
                fields.insertBitFieldAt(start - offset, field.getLength(), bits.getBitOffset(),
                    bits.getBaseDataType(), bits.getDeclaredBitSize(), field.getFieldName(), field.getComment());
            } else {
                fields.replaceAtOffset(start - offset, field.getDataType(), field.getLength(),
                    field.getFieldName(), field.getComment());
            }
            if (offsets.isEmpty() || offsets.getLast() != start) {
                offsets.add(start);
            }
        }
        var union = new UnionDataType(path, base + "_union", manager);
        if (fields.getNumDefinedComponents() == 1 && !first.isBitFieldComponent()) {
            union.add(first.getDataType(), first.getFieldName(), first.getComment());
        } else {
            union.add(fields, "fields", null);
        }
        union.add(type, name, null);
        for (int start : offsets) {
            parent.clearAtOffset(start);
        }
        parent.replaceAtOffset(offset, union, length, null, null);
    }
}
