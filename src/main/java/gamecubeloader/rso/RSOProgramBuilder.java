package gamecubeloader.rso;

import gamecubeloader.dol.DOLHeader;
import gamecubeloader.dol.DOLProgramBuilder;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.FileByteProvider;
import ghidra.app.util.demangler.DemangledFunction;
import ghidra.app.util.opinion.LoadException;
import ghidra.app.util.opinion.Loader.ImporterSettings;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Library;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import org.apache.commons.io.FilenameUtils;

import java.io.File;
import java.io.IOException;
import java.nio.file.AccessMode;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

import static gamecubeloader.rso.ModuleHeader.require;

/** Maps modules first, resolves names across the complete set, then patches the mapped bytes. */
public final class RSOProgramBuilder {
    private static final long BASE = 0x80000000L;
    private static final SourceType IMPORTED = SourceType.IMPORTED;

    private record Image(RSOModule module, Address base, Address[] sections, String prefix) {}
    private final Program program;
    private final ImporterSettings settings;
    private final boolean save;
    private final List<Image> images = new ArrayList<>();
    private final Map<String, Address> exports = new HashMap<>();
    private final Set<String> ambiguous = new HashSet<>();
    private final Map<String, Address> missing = new LinkedHashMap<>();
    private final Set<String> calls = new HashSet<>();
    private final ModuleSymbols symbols;
    private long cursor = BASE;

    private RSOProgramBuilder(Program program, ImporterSettings settings, boolean save) {
        this.program = program;
        this.settings = settings;
        this.save = save;
        symbols = new ModuleSymbols(program, settings);
    }

    /** Loads the selected RSO, or adds sibling modules to an already loaded DOL. */
    public static void load(Program program, ImporterSettings settings, DOLHeader dol,
            boolean siblings, boolean save) throws LoadException, CancelledException {
        try {
            new RSOProgramBuilder(program, settings, save).link(dol, siblings);
        } catch (CancelledException e) {
            throw e;
        } catch (Exception e) {
            throw new LoadException("RSO import failed for " + settings.provider().getName() + " - " + e.getMessage(), e);
        }
    }

    /** Finds one production tree alongside the DOL or one game directory below it. */
    private static File moduleDirectory(File root) throws IOException {
        File[] local = root.listFiles(file -> file.isFile() &&
            Set.of("rso", "sel").contains(FilenameUtils.getExtension(file.getName()).toLowerCase(Locale.ROOT)));
        require(local != null, "Cannot read the DOL directory");
        if (local.length > 0) {
            return root;
        }
        var candidates = new ArrayList<Path>();
        try (var children = Files.list(root.toPath())) {
            candidates.add(root.toPath().resolve("RSO/Production"));
            children.filter(Files::isDirectory).filter(path -> !Files.isSymbolicLink(path))
                .map(path -> path.resolve("RSO/Production")).forEach(candidates::add);
        }
        File selected = null;
        for (Path candidate : candidates) {
            if (Files.isDirectory(candidate) && Files.isRegularFile(candidate.resolve("selfile.sel")) &&
                    candidate.toRealPath().startsWith(root.toPath().toRealPath())) {
                require(selected == null, "Multiple production trees. Import an RSO from the desired tree.");
                selected = candidate.toFile();
            }
        }
        return selected != null ? selected : root;
    }

    private static File productionDol(File directory) throws IOException {
        File parent = directory.getParentFile();
        if (!directory.getName().equalsIgnoreCase("Production") || parent == null ||
                !parent.getName().equalsIgnoreCase("RSO")) {
            return null;
        }
        File root = parent.getParentFile();
        for (int depth = 0; root != null && depth < 2; depth++, root = root.getParentFile()) {
            File[] matches = root.listFiles(file -> file.isFile() &&
                FilenameUtils.getExtension(file.getName()).equalsIgnoreCase("dol"));
            if (matches != null && matches.length > 0) {
                require(matches.length == 1, "Multiple DOL candidates. Import from the desired DOL.");
                return matches[0];
            }
        }
        return null;
    }

    private void link(DOLHeader dol, boolean siblings) throws Exception {
        boolean selectedSel = dol == null && new ModuleHeader(new BinaryReader(settings.provider(), false)).isSel();
        ModuleExports table = selectedSel ? new ModuleExports(new BinaryReader(settings.provider(), false)) : null;
        if (selectedSel && program.getMemory().getBlock("MAIN_.text0") != null) {
            symbols.applySel(table, this::register);
            return;
        }
        List<File> modules = new ArrayList<>();
        File sel = null;
        File main = null;
        if (siblings) {
            File input = settings.provider().getFile();
            require(input != null, "Linking siblings requires a local file");
            File directory = input.getAbsoluteFile().getParentFile();
            if (dol != null) {
                directory = moduleDirectory(directory);
            }
            File[] files = directory.listFiles(File::isFile);
            require(files != null, "Cannot read the module directory");
            Arrays.sort(files);
            for (File file : files) {
                String ext = FilenameUtils.getExtension(file.getName()).toLowerCase(Locale.ROOT);
                if (!Set.of("rso", "sel", "dol").contains(ext) || Files.isSameFile(file.toPath(), input.toPath())) {
                    continue;
                }
                switch (ext) {
                    case "rso" -> modules.add(file);
                    case "sel" -> {
                        require(!selectedSel && sel == null, "Multiple SEL files in the module directory");
                        sel = file;
                    }
                    case "dol" -> {
                        if (dol == null) {
                            require(main == null, "Multiple DOL files in the module directory");
                            main = file;
                        }
                    }
                }
            }
            if (dol == null && main == null && (selectedSel || sel != null)) {
                main = productionDol(directory);
            }
        }
        boolean selectedRso = dol == null && !selectedSel;
        if (main != null && (selectedSel || sel != null)) {
            try (var provider = open(main)) {
                require(provider.length() >= DOLHeader.SIZE, "Truncated companion DOL");
                dol = new DOLHeader(new BinaryReader(provider, false));
                require(dol.CheckHeaderIsValid(), "Invalid companion DOL");
                var companion = new ImporterSettings(provider, main.getName(), settings.project(),
                    settings.projectRootPath(), settings.mirrorFsLayout(), settings.loadSpec(), settings.options(),
                    settings.consumer(), settings.log(), settings.monitor());
                DOLProgramBuilder.load(program, companion, dol, false, false);
            }
        }
        if (dol != null) {
            cursor = Math.max(BASE, dol.memoryEndAddress);
            if (selectedSel) {
                symbols.applySel(table, this::register);
            } else if (sel != null) {
                try (var provider = open(sel)) {
                    symbols.applySel(new ModuleExports(new BinaryReader(provider, false)), this::register);
                }
            }
        } else {
            if (sel != null) {
                settings.log().appendMsg("No companion DOL for " + sel.getName() + ", leaving DOL imports external");
            }
            if (program.getMemory().isEmpty()) {
                program.setImageBase(address(BASE), true);
            } else {
                cursor = Math.max(BASE, program.getMemory().getMaxAddress().getOffset() + 1);
            }
        }
        if (selectedRso) {
            map(settings.provider());
        }
        for (File file : modules) {
            try (var provider = open(file)) {
                map(provider);
            }
        }
        for (Image image : images) {
            collect(image);
        }
        allocateImports();
        for (Image image : images) {
            relocate(image);
        }
        for (Image image : images) {
            label(image);
        }
        int internal = images.stream().mapToInt(i -> i.module.internal.size()).sum();
        int external = images.stream().mapToInt(i -> i.module.external.size()).sum();
        settings.log().appendMsg("RSO", "%d modules, %d internal and %d external relocations, %d unresolved names"
            .formatted(images.size(), internal, external, missing.size()));
    }

    private static FileByteProvider open(File file) throws IOException {
        return new FileByteProvider(file, null, AccessMode.READ);
    }

    private Address address(long value) {
        return program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
    }

    private static long align(long value, int alignment) {
        return (value + alignment - 1) & -((long) alignment);
    }

    private void map(ByteProvider provider) throws Exception {
        var monitor = settings.monitor();
        monitor.checkCancelled();
        monitor.setMessage("Mapping " + provider.getName());
        var module = new RSOModule(new BinaryReader(provider, false));
        var h = module.header;
        require(!h.sel, "Expected an RSO module, found a SEL in " + provider.getName());
        String prefix = FilenameUtils.getBaseName(provider.getName());
        var sections = new Address[h.sections.length];
        long base = align(cursor, 32);
        long end = base;
        Set<Integer> code = new LinkedHashSet<>();
        for (int i = 0; i < h.sections.length; i++) {
            var s = h.sections[i];
            if (s.size() != 0 && !s.bss()) {
                end = Math.max(end, base + s.offset() + s.size());
                if (s.executable()) {
                    code.add(i);
                }
            }
        }
        for (var entry : h.entries) {
            code.add(entry.section());
        }
        long bss = align(end, 8);
        cursor = h.bss < 0 ? end : bss + h.sections[h.bss].size();
        require(cursor <= 0x100000000L, "RSO layout exceeds the 32-bit address space");
        var memory = program.getMemory();
        var bytes = memory.createFileBytes(provider.getName(), 0, provider.length(), provider.getInputStream(0), monitor);
        int text = code.isEmpty() ? -1 : code.iterator().next();
        for (int i = 0; i < sections.length; i++) {
            var s = h.sections[i];
            if (s.size() == 0) {
                continue;
            }
            boolean exec = code.contains(i);
            String suffix = s.bss() ? ".bss" : i == text ? ".text" : ".section" + i;
            Address start = address(s.bss() ? bss : base + s.offset());
            sections[i] = start;
            var block = s.bss() ? memory.createUninitializedBlock(prefix + suffix, start, s.size(), false) :
                memory.createInitializedBlock(prefix + suffix, start, bytes, s.offset(), s.size(), false);
            block.setPermissions(true, !exec, exec);
            block.setSourceName(provider.getName());
            block.setComment("RSO " + h.name + " section " + i);
        }
        images.add(new Image(module, address(base), sections, prefix));
    }

    private void register(String name, Address target) {
        Address old = exports.putIfAbsent(name, target);
        if (old != null && !old.equals(target)) {
            ambiguous.add(name);
        }
    }

    private Address exported(Image image, RSOModule.Export symbol) {
        return symbol.section() == RSOModule.ABS ? address(symbol.value()) :
            image.sections[symbol.section()].add(symbol.value());
    }

    private void collect(Image image) throws CancelledException {
        for (var symbol : image.module.exports) {
            settings.monitor().checkCancelled();
            register(symbol.name(), exported(image, symbol));
        }
        for (var reloc : image.module.external) {
            if (RSORelocator.branch(reloc.type())) {
                calls.add(image.module.imports.get(reloc.id()));
            }
        }
    }

    private void allocateImports() throws Exception {
        long start = align(cursor, 4);
        for (var image : images) {
            for (String name : image.module.imports) {
                if ((!exports.containsKey(name) || ambiguous.contains(name)) && !missing.containsKey(name)) {
                    if (ambiguous.contains(name)) {
                        settings.log().appendMsg("Multiple RSO definitions of " + name + ", leaving import external");
                    }
                    long slot = start + 4L * missing.size();
                    require(slot <= 0xfffffffcL, "RSO imports exceed address space");
                    missing.put(name, address(slot));
                }
            }
        }
        if (missing.isEmpty()) {
            return;
        }
        var block = program.getMemory().createUninitializedBlock(MemoryBlock.EXTERNAL_BLOCK_NAME,
            address(start), 4L * missing.size(), false);
        block.setPermissions(true, true, false);
        block.setComment("Unresolved RSO symbols");
        for (var entry : missing.entrySet()) {
            settings.monitor().checkCancelled();
            String name = entry.getKey();
            Address slot = entry.getValue();
            var manager = program.getExternalManager();
            if (calls.contains(name) || ModuleSymbols.decode(name) instanceof DemangledFunction) {
                var external = manager.addExtFunction(Library.UNKNOWN, name, null, IMPORTED);
                var body = new AddressSet(slot, slot.add(3));
                program.getFunctionManager().createThunkFunction(null, program.getGlobalNamespace(), slot,
                    body, external.getFunction(), SourceType.DEFAULT);
                symbols.demangle(name, external.getExternalSpaceAddress());
            } else {
                manager.addExtLocation(Library.UNKNOWN, name, null, IMPORTED);
                program.getSymbolTable().createLabel(slot, name, IMPORTED);
                symbols.demangle(name, slot);
            }
        }
        settings.log().appendMsg(missing.size() + " unresolved RSO imports mapped to EXTERNAL");
    }

    private void relocate(Image image) throws Exception {
        var module = image.module;
        for (var reloc : module.internal) {
            settings.monitor().checkCancelled();
            Address target = image.sections[reloc.id()];
            String name = program.getMemory().getBlock(target).getName();
            RSORelocator.apply(program, image.base.add(reloc.offset()), reloc, target, name, settings.log(), save);
        }
        for (var reloc : module.external) {
            settings.monitor().checkCancelled();
            String name = module.imports.get(reloc.id());
            Address target = missing.getOrDefault(name, exports.get(name));
            RSORelocator.apply(program, image.base.add(reloc.offset()), reloc, target, name, settings.log(), save);
        }
    }

    private void label(Image image) throws Exception {
        var entries = image.module.header.entries;
        for (var entry : entries) {
            Address target = image.sections[entry.section()].add(entry.offset());
            symbols.define(entry.name(), target, true);
            if (images.size() > 1) {
                var namespace = program.getSymbolTable().getOrCreateNameSpace(program.getGlobalNamespace(),
                    image.prefix, IMPORTED);
                program.getFunctionManager().getFunctionAt(target).setParentNamespace(namespace);
            }
        }
        for (var symbol : image.module.exports) {
            if (entries.stream().anyMatch(entry -> entry.name().equals(symbol.name()) &&
                    entry.section() == symbol.section() && entry.offset() == symbol.value())) {
                continue;
            }
            Address target = exported(image, symbol);
            boolean code = symbol.section() != RSOModule.ABS &&
                symbol.value() < image.module.header.sections[symbol.section()].size() &&
                program.getMemory().getBlock(target).isExecute();
            symbols.define(symbol.name(), target, code);
        }
    }
}
