package gamecubeloader.analyzer.dwarf;

import gamecubeloader.common.CwDemangle;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.InvalidNameException;
import ghidra.util.task.TaskMonitor;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static gamecubeloader.analyzer.dwarf.Dwarf1Reader.*;

/** Associates unqualified DWARF class records with specializations proven by linkage names. */
final class Dwarf1TemplateNames {
    private record Wrapper(String base, String field, String target) {}
    private final Map<String, Wrapper> generated = new HashMap<>();
    private final Map<Integer, String> owners = new HashMap<>();
    private final Map<Integer, String> arguments = new HashMap<>();
    private final Map<Wrapper, String> wrappers = new HashMap<>();

    private static int reference(Entry entry) {
        var modified = entry.block(MODIFIED_USER);
        return modified != null && modified.remaining() >= 4 ?
            modified.getInt(modified.limit() - 4) : entry.number(USER, -1);
    }

    private static String consistent(String left, String right) {
        return left.equals(right) ? left : "";
    }

    private void remember(Map<Integer, String> names, int offset, List<String> path) {
        if (offset >= 0 && !path.isEmpty() && path.getLast().contains("<")) {
            names.merge(offset, path.getLast(), Dwarf1TemplateNames::consistent);
        }
    }

    void index(Unit unit) {
        for (Entry method : unit.entries().values()) {
            String linkage = method.text(MANGLED);
            if (!linkage.contains("<")) {
                continue;
            }
            var symbol = CwDemangle.parse(linkage);
            if (symbol == null) {
                continue;
            }
            remember(owners, method.number(OWNER, -1), symbol.scope());
            if (symbol.arguments() == null || !symbol.local().isEmpty()) {
                continue;
            }
            var params = method.children().stream()
                .filter(e -> e.tag() == PARAMETER && !e.name().equals("this")).toList();
            if (params.size() == symbol.arguments().size()) {
                for (int i = 0; i < params.size(); i++) {
                    remember(arguments, reference(params.get(i)), symbol.arguments().get(i).path());
                }
            }
            if (symbol.result() != null) {
                remember(arguments, reference(method), symbol.result().path());
            }
        }
        // Another unit can contain an identical wrapper with no out-of-line methods.
        for (Entry entry : unit.entries().values()) {
            Wrapper key = wrapper(unit, entry);
            if (key == null) {
                continue;
            }
            String hash = Integer.toHexString(Dwarf1Types.layout(unit, entry, 4).hashCode());
            generated.put(key.base + "_" + hash, key);
            String name = direct(entry);
            if (name != null && name.endsWith(">")) {
                String argument = name.substring(key.base.length() + 1, name.length() - 1);
                if (argument.equals(key.target) || (argument.endsWith("::" + key.target) &&
                        !argument.contains(",") && !argument.contains("<"))) {
                    wrappers.merge(key, name, Dwarf1TemplateNames::consistent);
                }
            }
        }
    }

    private String direct(Entry entry) {
        String name = owners.getOrDefault(entry.offset(), arguments.get(entry.offset()));
        return name != null && name.startsWith(entry.name() + "<") ? name : null;
    }

    private Wrapper wrapper(Unit unit, Entry entry) {
        if ((entry.tag() != CLASS && entry.tag() != STRUCT) || entry.number(SIZE, 0) != 4) {
            return null;
        }
        Entry field = null;
        for (Entry child : entry.children()) {
            if (child.tag() == BASE) {
                return null;
            }
            if (child.tag() == MEMBER) {
                if (field != null) {
                    return null;
                }
                field = child;
            }
        }
        if (field == null) {
            return null;
        }
        var bytes = field.block(MODIFIED_USER);
        if (bytes == null || bytes.remaining() != 5 || bytes.get() != 1) {
            return null;
        }
        Entry target = unit.entries().get(bytes.getInt());
        return target == null || target.name().isEmpty() ? null :
            new Wrapper(entry.name(), field.name(), target.name());
    }

    String lookup(Unit unit, Entry entry) {
        String name = direct(entry);
        return name != null ? name : wrappers.get(wrapper(unit, entry));
    }

    /** Rename matching generated types in place so existing parent structures keep their references. */
    void migrate(DataTypeManager manager, TaskMonitor monitor) throws CancelledException {
        var category = manager.getCategory(new ghidra.program.model.data.CategoryPath("/DWARF1"));
        if (category == null) {
            return;
        }
        for (var type : category.getDataTypes()) {
            monitor.checkCancelled();
            var key = generated.get(type.getName());
            if (key == null || !(type instanceof Structure struct) ||
                    struct.getLength() != 4 || struct.getNumDefinedComponents() != 1) {
                continue;
            }
            var field = struct.getDefinedComponents()[0];
            if (!(field.getDataType() instanceof Pointer pointer) || pointer.getDataType() == null ||
                    field.getOffset() != 0 || field.getLength() != 4) {
                continue;
            }
            if (!key.field.equals(field.getFieldName()) || !key.target.equals(pointer.getDataType().getName())) {
                continue;
            }
            String name = wrappers.get(key);
            if (name != null && !name.isEmpty() && category.getDataType(name) == null) {
                try {
                    struct.setName(name);
                } catch (InvalidNameException | DuplicateNameException ignored) {
                    // Preserve the original type if the data type manager refuses the new name.
                }
            }
        }
    }
}
