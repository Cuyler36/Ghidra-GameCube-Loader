package gamecubeloader.analyzer.dwarf;

import gamecubeloader.common.CwDemangle;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.store.LockException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.util.StringPropertyMap;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Map;

import static gamecubeloader.analyzer.dwarf.Dwarf1Reader.*;
import static ghidra.program.model.symbol.SourceType.IMPORTED;

/** Applies linked DWARF records without clearing existing code, data or user signatures. */
final class Dwarf1Importer {
    private final Program program;
    private final TaskMonitor monitor;
    private final MessageLog log;
    private final Map<Integer, DataType> previous = new HashMap<>();
    private final Map<String, String> layouts = new HashMap<>();
    private final boolean locals;
    private final boolean sourceLines;
    private static final String LINKAGE = "CodeWarrior Linkage Name";
    private final Dwarf1TemplateNames templates = new Dwarf1TemplateNames();
    private StringPropertyMap linkageNames;
    private int units;
    private int functions;
    private int variables;
    private int mapped;
    private int warnings;
    private int corrected;

    Dwarf1Importer(Program program, TaskMonitor monitor, MessageLog log, boolean locals, boolean sourceLines) {
        this.program = program;
        this.monitor = monitor;
        this.log = log;
        this.locals = locals;
        this.sourceLines = sourceLines;
    }

    private void warn(Entry entry, String message) {
        if (++warnings <= 20) {
            log.appendMsg("DWARF 1", "0x%x %s: %s".formatted(entry.offset(), entry.name(), message));
        }
    }

    /**
     * A method in a header can reference a class in an earlier compilation unit.
     * Index those references before resolving class layouts.
     */
    private void indexOwners(byte[] debug) throws IOException, CancelledException {
        var reader = new Dwarf1Reader(debug, monitor);
        monitor.initialize(debug.length);
        monitor.setMessage("Indexing CodeWarrior class names");
        for (Unit unit = reader.next(); unit != null; unit = reader.next()) {
            templates.index(unit);
            monitor.setProgress(reader.position());
        }
    }

    void run(Dwarf1Sections sections) throws IOException, CancelledException {
        indexOwners(sections.debug());
        templates.migrate(program.getDataTypeManager(), monitor);
        var reader = new Dwarf1Reader(sections.debug(), monitor);
        var lines = new Dwarf1Lines(program, sections.lines());
        monitor.initialize(sections.debug().length);
        boolean canMap = sourceLines && program.hasExclusiveAccess();
        if (sourceLines && !canMap) {
            log.appendMsg("DWARF 1", "Source maps require exclusive access");
        }
        for (Unit unit = reader.next(); unit != null; unit = reader.next()) {
            ++units;
            monitor.setMessage("DWARF 1: " + unit.root().name());
            var types = new Dwarf1Types(program.getDataTypeManager(), unit, previous, layouts, templates, this::warn);
            types.install(monitor);
            for (Entry entry : unit.entries().values()) {
                monitor.checkCancelled();
                try {
                    switch (entry.tag()) {
                        case FUNCTION, GLOBAL_FUNCTION, ENTRY_POINT -> function(entry, types, sections.sizes());
                        case GLOBAL, LOCAL -> variable(entry, types);
                        case LABEL -> label(entry);
                    }
                } catch (InvalidInputException | DuplicateNameException | CircularDependencyException |
                        ghidra.program.database.function.OverlappingFunctionException |
                        ghidra.program.model.util.CodeUnitInsertionException | IllegalArgumentException ex) {
                    warn(entry, ex.toString());
                }
            }
            if (canMap) {
                try {
                    mapped += lines.apply(unit, sections.sizes(), monitor);
                } catch (LockException | AddressOverflowException | IllegalArgumentException | IOException ex) {
                    warn(unit.root(), ex.toString());
                }
            }
            monitor.setProgress(reader.position());
        }
        if (units == 0) {
            throw new IOException("No DWARF 1 compilation units");
        }
        log.appendMsg("DWARF 1", "%d units, %d functions, %d variables, %d source ranges, %d linked size corrections, %d warnings"
            .formatted(units, functions, variables, mapped, corrected, warnings));
    }

    private Address address(int value) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(Integer.toUnsignedLong(value));
    }

    private Namespace namespace(Entry entry, Dwarf1Types types) throws DuplicateNameException, InvalidInputException {
        Namespace global = program.getGlobalNamespace();
        int owner = entry.number(OWNER, -1);
        if (owner < 0) {
            return global;
        }
        DataType type = types.resolve(owner);
        if (type == DataType.DEFAULT) {
            return global;
        }
        String name = SymbolUtilities.replaceInvalidChars(type.getName(), true);
        var symbols = program.getSymbolTable();
        Namespace existing = symbols.getNamespace(name, global);
        return existing != null ? existing : symbols.createClass(global, name, IMPORTED);
    }

    private Namespace namespace(Entry entry, Dwarf1Types types, CwDemangle.Symbol symbol)
            throws DuplicateNameException, InvalidInputException {
        if (symbol == null || symbol.scope().isEmpty()) {
            return namespace(entry, types);
        }
        Namespace parent = program.getGlobalNamespace();
        var table = program.getSymbolTable();
        var path = symbol.scope();
        for (int i = 0; i < path.size(); ++i) {
            String part = SymbolUtilities.replaceInvalidChars(path.get(i), true);
            Namespace existing = table.getNamespace(part, parent);
            if (existing != null) {
                parent = existing;
            } else if (i == path.size() - 1 && entry.attributes().containsKey(OWNER)) {
                parent = table.createClass(parent, part, IMPORTED);
            } else {
                parent = table.getOrCreateNameSpace(parent, part, IMPORTED);
            }
        }
        return parent;
    }

    /** Retains the exact linker name without displaying a second label in the listing. */
    private void rememberLinkage(Address start, String linkage) throws DuplicateNameException {
        var properties = program.getUsrPropertyManager();
        if (linkageNames == null) {
            linkageNames = properties.getStringPropertyMap(LINKAGE);
            if (linkageNames == null) {
                linkageNames = properties.createStringPropertyMap(LINKAGE);
            }
        }
        linkageNames.add(start, linkage);
        var alias = program.getSymbolTable().getSymbol(linkage, start, program.getGlobalNamespace());
        if (alias != null && alias.getSymbolType() == SymbolType.LABEL && !alias.isPrimary() &&
                alias.getSource() == IMPORTED && !alias.isPinned()) {
            alias.delete();
        }
    }

    private void function(Entry entry, Dwarf1Types types, Map<Integer, Integer> sizes) throws InvalidInputException,
            DuplicateNameException, CircularDependencyException,
            ghidra.program.database.function.OverlappingFunctionException {
        int low = entry.number(LOW_PC, 0);
        int high = entry.number(HIGH_PC, 0);
        Integer linkedSize = sizes.get(low);
        if (linkedSize != null && high != low + linkedSize) {
            high = low + linkedSize;
            ++corrected;
        }
        if (low == 0 || Integer.compareUnsigned(high, low) <= 0 || entry.name().isBlank()) {
            return;
        }
        var start = address(low);
        var end = address(high - 1);
        var block = program.getMemory().getBlock(start);
        if (block == null || !block.isExecute() || !block.contains(end)) {
            return;
        }
        var manager = program.getFunctionManager();
        Function fn = manager.getFunctionAt(start);
        if (fn != null && (fn.isThunk() || fn.getSignatureSource() == SourceType.USER_DEFINED ||
                fn.getSymbol().getSource() == SourceType.USER_DEFINED)) {
            return;
        }
        String linkage = entry.text(MANGLED);
        var decoded = CwDemangle.parse(linkage);
        if (decoded != null && (decoded.arguments() == null || !decoded.local().isEmpty())) {
            decoded = null;
        }
        var owner = namespace(entry, types, decoded);
        String leaf = decoded == null ? entry.name() : decoded.name();
        if (decoded == null && !owner.isGlobal() && (leaf.equals("__ct") || leaf.equals("__dt"))) {
            String base = owner.getName().split("<", 2)[0];
            leaf = leaf.equals("__ct") ? base : "~" + base;
        }
        String name = SymbolUtilities.replaceInvalidChars(leaf, true);
        if (fn == null) {
            var body = new AddressSet(start, end);
            if (manager.getFunctionsOverlapping(body).hasNext()) {
                warn(entry, "Overlapping function at " + start);
                return;
            }
            fn = manager.createFunction(name, owner, start, body, IMPORTED);
        } else if (fn.getSymbol().getSource() != IMPORTED ||
                fn.getName().equals(linkage) || fn.getName().equals(entry.name()) || fn.getName().equals(name)) {
            fn.getSymbol().setNameAndNamespace(name, owner, IMPORTED);
        }
        if (!linkage.isBlank() && !linkage.equals(name) && fn.getName().equals(name)) {
            rememberLinkage(start, linkage);
        }
        var args = new ArrayList<Parameter>();
        boolean variadic = false;
        boolean method = false;
        for (Entry child : entry.children()) {
            if (child.tag() == VARARGS) {
                variadic = true;
            } else if (child.tag() == PARAMETER) {
                if (child.name().equals("this") && args.isEmpty() && !owner.isGlobal() &&
                        program.getCompilerSpec().getCallingConvention("__thiscall") != null) {
                    method = true;
                    continue;
                }
                var type = types.typeOf(child);
                if (type instanceof VoidDataType) {
                    continue;
                }
                String param = child.name().isBlank() ? null : SymbolUtilities.replaceInvalidChars(child.name(), true);
                args.add(new ParameterImpl(param, type, program, IMPORTED));
            }
        }
        var result = new ReturnParameterImpl(types.typeOf(entry), program);
        fn.updateFunction(method ? "__thiscall" : Function.DEFAULT_CALLING_CONVENTION_STRING,
            result, args, Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, false, IMPORTED);
        fn.setVarArgs(variadic);
        ++functions;
        if (locals) {
            for (Entry child : entry.children()) {
                if (child.tag() == LOCAL) {
                    registerLocal(fn, child, types);
                }
            }
        }
    }

    private void registerLocal(Function fn, Entry entry, Dwarf1Types types) {
        var location = entry.block(LOCATION);
        if (location == null || location.remaining() != 5 || entry.name().isBlank()) {
            return;
        }
        int op = Byte.toUnsignedInt(location.get());
        int index = location.getInt();
        if (index < 0 || index > 31 || (op != REGISTER && op != 0x80 && op != 0x81)) {
            return;
        }
        var register = program.getRegister((op == REGISTER ? "r" : "f") + index);
        var type = types.typeOf(entry);
        if (register == null || type.getLength() <= 0 || type.getLength() > register.getMinimumByteSize()) {
            return;
        }
        for (Variable existing : fn.getAllVariables()) {
            if (entry.name().equals(existing.getName()) || existing.getVariableStorage().intersects(register)) {
                return;
            }
        }
        try {
            fn.addLocalVariable(new LocalVariableImpl(entry.name(), 0, type, register, program, IMPORTED), IMPORTED);
        } catch (DuplicateNameException | InvalidInputException ex) {
            warn(entry, ex.toString());
        }
    }

    private void variable(Entry entry, Dwarf1Types types) throws InvalidInputException,
            ghidra.program.model.util.CodeUnitInsertionException, DuplicateNameException {
        var location = entry.block(LOCATION);
        if (location == null || location.remaining() != 5 || location.get() != ADDRESS || entry.name().isBlank()) {
            return;
        }
        var start = address(location.getInt());
        var block = program.getMemory().getBlock(start);
        if (block == null || start.getOffset() == 0) {
            return;
        }
        var name = SymbolUtilities.replaceInvalidChars(entry.name(), true);
        program.getSymbolTable().createLabel(start, name, namespace(entry, types), IMPORTED);
        ++variables;
        DataType type = types.typeOf(entry);
        if (type == DataType.DEFAULT || type.getLength() <= 0 || type.getLength() - 1 > block.getEnd().subtract(start)) {
            return;
        }
        var listing = program.getListing();
        if (!block.isExecute() && listing.isUndefined(start, start.add(type.getLength() - 1))) {
            listing.createData(start, type);
        }
    }

    private void label(Entry entry) throws InvalidInputException {
        var address = address(entry.number(LOW_PC, 0));
        if (address.getOffset() != 0 && program.getMemory().contains(address) && !entry.name().isBlank()) {
            program.getSymbolTable().createLabel(address, SymbolUtilities.replaceInvalidChars(entry.name(), true), IMPORTED);
        }
    }
}
