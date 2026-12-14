package gamecubeloader.rso;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.opinion.LoadException;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;

import java.util.List;

import static gamecubeloader.rso.ModuleHeader.require;

/** Presents an executable's export file as a typed table, or imports its names into a DOL. */
public final class SELProgramBuilder {
    private static final SourceType IMPORTED = SourceType.IMPORTED;
    private final Program program;
    private final ImporterSettings settings;

    private SELProgramBuilder(Program program, ImporterSettings settings) {
        this.program = program;
        this.settings = settings;
    }

    public static void load(Program program, ImporterSettings settings) throws LoadException, CancelledException {
        try {
            var table = new ModuleExports(new BinaryReader(settings.provider(), false));
            require(table.header.isSel(), "Expected a SEL export table");
            if (program.getMemory().getBlock("MAIN_.text0") != null) {
                new ModuleSymbols(program, settings).applySel(table, (name, target) -> {});
            } else {
                new SELProgramBuilder(program, settings).displaySel(table);
            }
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) {
            throw new LoadException("SEL import failed for " + settings.provider().getName() + " - " + e.getMessage(), e);
        }
    }

    private Address address(long value) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    /** A SEL without its executable contains metadata only. Show records at their file offsets. */
    private void displaySel(ModuleExports sel) throws Exception {
        var provider = settings.provider();
        var memory = program.getMemory();
        var listing = program.getListing();
        var symbols = program.getSymbolTable();
        var namespace = symbols.getOrCreateNameSpace(program.getGlobalNamespace(), "SEL", IMPORTED);
        try (var input = provider.getInputStream(0)) {
            var bytes = memory.createFileBytes(provider.getName(), 0, provider.length(), input, settings.monitor());
            var block = memory.createInitializedBlock("SEL", address(0), bytes, 0, provider.length(), false);
            block.setPermissions(true, false, false);
            block.setComment("RSO export table for " + sel.header.name);
        }
        var record = new StructureDataType("RSOExport", 0, program.getDataTypeManager());
        for (String field : List.of("nameOffset", "value", "section", "hash")) {
            record.add(DWordDataType.dataType, field, null);
        }
        var type = program.getDataTypeManager().resolve(record, null);
        long offset = sel.header.exports.offset();
        for (var symbol : sel.exports) {
            settings.monitor().checkCancelled();
            Address at = address(offset);
            listing.createData(at, type);
            symbols.createLabel(at, symbol.name(), namespace, IMPORTED);
            var decoded = ModuleSymbols.decode(symbol.name());
            String name = decoded == null || decoded.getOriginalDemangled() == null ? symbol.name() : decoded.getOriginalDemangled();
            String location = symbol.section() == ModuleExports.ABS ? "absolute" : "section " + symbol.section();
            listing.setComment(at, CommentType.EOL, "%s  %s  0x%x".formatted(name, location, symbol.value()));
            long nameOffset = sel.header.exportNames + Integer.toUnsignedLong(memory.getInt(at));
            var string = address(nameOffset);
            if (listing.getDefinedDataAt(string) == null) {
                listing.createData(string, ghidra.program.model.data.TerminatedStringDataType.dataType);
            }
            program.getReferenceManager().addMemoryReference(at, string,
                ghidra.program.model.symbol.RefType.DATA, IMPORTED, 0);
            offset += 16;
        }
        settings.log().appendMsg("SEL", sel.exports.size() + " export records displayed at file offsets");
    }
}
