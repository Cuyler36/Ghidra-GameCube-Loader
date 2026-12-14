package gamecubeloader.analyzer.dwarf;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.bin.format.elf.ElfException;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.Options;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

import java.io.File;
import java.io.IOException;
import java.nio.BufferUnderflowException;

/**
 * Imports DWARF 1.1 from a linked GameCube ELF or from a matching ELF supplied
 * alongside a DOL. Addresses refer to the original link address of each section.
 */
public final class Dwarf1Analyzer extends AbstractAnalyzer {
    private static final String ELF = "External debug ELF";
    private static final String LINES = "Import source lines";
    private static final String LOCALS = "Import register locals";
    private File file;
    private boolean lines = true;
    private boolean locals = true;

    /** Registers a whole-image analysis pass before the CodeWarrior demangler. */
    public Dwarf1Analyzer() {
        super("DWARF 1 (CodeWarrior)", "Import linked DWARF 1.1 types, signatures, variables and source lines.",
            AnalyzerType.BYTE_ANALYZER);
        setSupportsOneTimeAnalysis();
        setDefaultEnablement(true);
        setPriority(AnalysisPriority.FUNCTION_ANALYSIS.before());
    }

    @Override
    public boolean canAnalyze(Program program) {
        var language = program.getLanguage();
        return language.isBigEndian() && program.getDefaultPointerSize() == 4 &&
            language.getProcessor().toString().equals("PowerPC");
    }

    @Override
    public void registerOptions(Options options, Program program) {
        options.registerOption(ELF, OptionType.FILE_TYPE, null, null,
            "Linked PowerPC executable with the same addresses as this program. Leave empty for embedded debug data.");
        options.registerOption(LINES, true, null, "Map source files and line ranges from the .line section.");
        options.registerOption(LOCALS, true, null, "Add register locals when the storage is available.");
    }

    @Override
    public void optionsChanged(Options options, Program program) {
        file = options.getFile(ELF, null);
        lines = options.getBoolean(LINES, true);
        locals = options.getBoolean(LOCALS, true);
    }

    @Override
    public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
            throws CancelledException {
        try {
            var sections = Dwarf1Sections.load(program, file, log);
            if (sections != null) {
                new Dwarf1Importer(program, monitor, log, locals, lines).run(sections);
            }
            return true;
        } catch (IOException | MemoryAccessException | ElfException | BufferUnderflowException ex) {
            log.appendMsg(getName(), "DWARF import failed: " + ex);
            return false;
        }
    }
}
