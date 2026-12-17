package gamecubeloader.rso;

import gamecubeloader.common.CodeWarriorDemangler;
import ghidra.app.util.demangler.DemangledObject;
import ghidra.app.util.demangler.DemanglerOptions;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import java.util.Arrays;
import java.util.function.BiConsumer;

import static gamecubeloader.rso.ModuleHeader.require;

/** Applies module symbols and resolves executable exports against the DOL memory layout. */
final class ModuleSymbols {
    private static final SourceType IMPORTED = SourceType.IMPORTED;
    private final Program program;
    private final ImporterSettings settings;
    private final CodeWarriorDemangler demangler = new CodeWarriorDemangler();
    private final DemanglerOptions options = new DemanglerOptions();

    ModuleSymbols(Program program, ImporterSettings settings) {
        this.program = program;
        this.settings = settings;
        options.setApplySignature(true);
    }

    static DemangledObject decode(String name) {
        try {
            return CodeWarriorDemangler.demangleSymbol(name);
        } catch (RuntimeException invalid) {
            // A symbol outside the demangler's grammar still has a usable linkage name.
            return null;
        }
    }

    private Address address(long value) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    void define(String name, Address target, boolean code) throws Exception {
        settings.monitor().checkCancelled();
        var symbols = program.getSymbolTable();
        var functions = program.getFunctionManager();
        if (code) {
            symbols.addExternalEntryPoint(target);
        }
        if (code && functions.getFunctionContaining(target) == null) {
            functions.createFunction(name, target, new AddressSet(target), IMPORTED);
        } else {
            symbols.createLabel(target, name, IMPORTED);
        }
        demangle(name, target);
    }

    void demangle(String name, Address target) throws CancelledException {
        try {
            var result = demangler.demangle(demangler.createMangledContext(name, options, program, target));
            if (result != null) {
                result.applyTo(program, target, options, settings.monitor());
            }
        } catch (Exception e) {
            settings.monitor().checkCancelled();
            settings.log().appendMsg("Could not demangle " + name + " at " + target + " - " + e.getMessage());
        }
    }

    void applySel(ModuleExports sel, BiConsumer<String, Address> register) throws Exception {
        require(sel.header.sel, "Expected a SEL export table");
        int resolved = 0;
        for (var symbol : sel.exports) {
            Address target;
            boolean code = false;
            if (symbol.section() == ModuleExports.ABS) {
                target = address(symbol.value());
            } else {
                var block = dolBlock(symbol.section());
                if (block == null || symbol.value() >= block.getSize()) {
                    settings.log().appendMsg("Cannot map SEL export " + symbol.name() + " in section " + symbol.section());
                    continue;
                }
                target = block.getStart().add(symbol.value());
                code = block.isExecute();
            }
            register.accept(symbol.name(), target);
            define(symbol.name(), target, code);
            resolved++;
        }
        settings.log().appendMsg("SEL", resolved + " of " + sel.exports.size() + " exports mapped to the DOL");
    }

    /** SEL indices describe the standard DOL layout, independently of RSO section numbers. */
    private MemoryBlock dolBlock(int id) {
        var memory = program.getMemory();
        String block = switch (id) {
            case 1 -> "MAIN_.text0";
            case 2 -> "MAIN_.text1";
            case 3, 4, 5, 6 -> "MAIN_.data" + (id - 1);
            case 7 -> "MAIN_uninitialized0";
            case 8, 9 -> "MAIN_.data" + (id - 2);
            case 11, 12 -> "MAIN_uninitialized" + (id - 10);
            case 241 -> "MAIN_.data1";
            default -> null;
        };
        if (block == null) {
            return null;
        }
        var result = memory.getBlock(block);
        if (result == null && (id == 2 || id == 6)) {
            String prefix = id == 2 ? "MAIN_.text" : "MAIN_.data";
            var candidates = Arrays.stream(memory.getBlocks()).filter(b -> b.getName().startsWith(prefix)).toList();
            if (candidates.size() == 1) {
                return candidates.getFirst();
            }
        }
        return result;
    }
}
