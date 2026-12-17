/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package gamecubeloader;

import gamecubeloader.apploader.ApploaderHeader;
import gamecubeloader.apploader.ApploaderProgramBuilder;
import gamecubeloader.common.Yaz0;
import gamecubeloader.dol.DOLHeader;
import gamecubeloader.dol.DOLProgramBuilder;
import gamecubeloader.ramdump.RAMDumpProgramBuilder;
import gamecubeloader.rso.ModuleHeader;
import gamecubeloader.rel.RELHeader;
import gamecubeloader.rel.RELProgramBuilder;
import gamecubeloader.rso.RSOProgramBuilder;
import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.opinion.BinaryLoader;
import ghidra.app.util.opinion.LoadException;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;

/**
 * Probes GameCube and Wii binaries and dispatches to the appropriate program builder.
 */
public class GameCubeLoader extends BinaryLoader {
	public static final String BIN_NAME = "Nintendo GameCube/Wii Binary";

	private enum BinaryType {
		DOL, REL, RSO, APPLOADER, RAMDUMP, UNKNOWN
	}

	public static final String LINK_RSO = "Link sibling RSO modules and SEL exports";
	private static final int RAM_MEM1_SIZE = 0x01800000;

	private static final String ADD_RESERVED_AND_HARDWAREREGISTERS = "Create OS global memory section & hardware register memory sections";
	private static final String AUTOLOAD_MAPS_OPTION_NAME = "Automatically load symbol map files with corresponding names";
	private static final String ADD_RELOCATIONS_OPTION_NAME = "Add relocation info to Relocation Table view (WARNING: Slow when using symbol maps)";
	private static final String SPECIFY_BINARY_MEM_ADDRESSES = "Manually specify the memory address of each module loaded";

	private ModuleHeader moduleHeader;
	private BinaryType binaryType = BinaryType.UNKNOWN;
	private DOLHeader dolHeader;
	private RELHeader relHeader;
	private ApploaderHeader apploaderHeader;

	@Override
	public String getName() {
		return switch (this.binaryType) {
			case DOL -> BIN_NAME + " (Executable)";
			case REL -> BIN_NAME + " (Relocatable Module)";
			case RSO -> BIN_NAME + " (RSO Module)";
			case APPLOADER -> BIN_NAME + " (Apploader)";
			case RAMDUMP -> BIN_NAME + " (RAM Dump)";
			default -> BIN_NAME;
		};
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();

		binaryType = BinaryType.UNKNOWN;
		moduleHeader = null;
		if (provider.length() < ApploaderHeader.HEADER_SIZE) {
			return loadSpecs;
		}
		BinaryReader probe = new BinaryReader(provider, false);
		if (ModuleHeader.matches(probe)) {
			try {
				moduleHeader = new ModuleHeader(probe);
			} catch (IOException invalid) {
				return loadSpecs;
			}
		}

		Yaz0 yaz0 = new Yaz0();
		if (yaz0.IsValid(provider)) {
			provider = yaz0.Decompress(provider);
			var reader = new BinaryReader(provider, false);
			var header = new RELHeader(reader);
			if (header.IsValid(reader)) {
				binaryType = BinaryType.REL;
				relHeader = header;
			}
		} else {
			// Attempt to determine the binary type based off of the info in it.
			BinaryReader reader = new BinaryReader(provider, false);

			if (moduleHeader != null) {
				if (!moduleHeader.isSel()) {
					binaryType = BinaryType.RSO;
				}
			} else if (provider.length() == RAM_MEM1_SIZE &&
					(reader.readUnsignedInt(0x18) == 0x5D1C9EA3L || reader.readUnsignedInt(0x1C) == 0xC2339F3DL)) {
				binaryType = BinaryType.RAMDUMP;
			} else if (provider.length() >= DOLHeader.SIZE && (dolHeader = new DOLHeader(reader)).CheckHeaderIsValid()) {
				binaryType = BinaryType.DOL;
			} else if (provider.length() >= 0x40 && reader.readUnsignedInt(12) > 0 &&
					reader.readUnsignedInt(12) <= provider.length() / 8 &&
					reader.readUnsignedInt(28) <= 3 && (relHeader = new RELHeader(reader)).IsValid(reader)) {
				binaryType = BinaryType.REL;
			} else if ((apploaderHeader = new ApploaderHeader(reader)).IsValid()) {
				binaryType = BinaryType.APPLOADER;
			}
		}

		if (binaryType != BinaryType.UNKNOWN) {
			loadSpecs.add(new LoadSpec(this, 0, new LanguageCompilerSpecPair("PowerPC:BE:32:Gekko_Broadway", "default"), true));
		}

		return loadSpecs;
	}

	@Override
	protected void loadProgramInto(Program program, ImporterSettings settings) throws LoadException, CancelledException {
		boolean autoLoadMaps = OptionUtils.getBooleanOptionValue(AUTOLOAD_MAPS_OPTION_NAME, settings.options(), true);
		boolean linkRso = OptionUtils.getBooleanOptionValue(LINK_RSO, settings.options(), false);
		boolean saveRelocations = OptionUtils.getBooleanOptionValue(ADD_RELOCATIONS_OPTION_NAME, settings.options(), moduleHeader != null);
		boolean createDefaultSections = OptionUtils.getBooleanOptionValue(ADD_RESERVED_AND_HARDWAREREGISTERS, settings.options(), true);
		boolean specifyFileMemAddresses = OptionUtils.getBooleanOptionValue(SPECIFY_BINARY_MEM_ADDRESSES, settings.options(), false);

		if (linkRso && moduleHeader != null) {
			RSOProgramBuilder.load(program, settings, null, true, saveRelocations);
			// Without a matching executable, the SEL still needs its table view.
			if (!moduleHeader.isSel() || program.getMemory().getBlock("MAIN_.text0") != null) {
				return;
			}
		}

		switch (Objects.requireNonNull(this.binaryType)) {
			case DOL -> {
				DOLProgramBuilder.load(program, settings, dolHeader, autoLoadMaps, createDefaultSections);
				if (linkRso) {
					RSOProgramBuilder.load(program, settings, dolHeader, true, saveRelocations);
				}
			}
			case REL ->
				RELProgramBuilder.load(program, settings, relHeader, autoLoadMaps, saveRelocations, createDefaultSections, specifyFileMemAddresses);
			case RSO -> RSOProgramBuilder.load(program, settings, null, false, saveRelocations);
			case APPLOADER -> ApploaderProgramBuilder.load(program, settings, apploaderHeader, createDefaultSections);
			case RAMDUMP -> RAMDumpProgramBuilder.load(program, settings, createDefaultSections);
			case UNKNOWN -> throw new LoadException("Failed to load, unsupported binary type");
		}
	}

	/** Ghidra 12.2 moved the editor and command-line parser to the typed option class. */
	@SuppressWarnings("removal")
	private static Option booleanOption(String name, boolean value, String argument) {
		try {
			var type = Class.forName("ghidra.app.util.importer.options.BooleanOption").asSubclass(Option.class);
			return type.getConstructor(String.class, boolean.class, String.class, String.class,
				String.class, boolean.class, String.class)
				.newInstance(name, value, argument, null, null, false, null);
		} catch (ClassNotFoundException legacy) {
			return new Option(name, value, Boolean.class, argument);
		} catch (ReflectiveOperationException e) {
			throw new IllegalStateException("Cannot create Ghidra option " + name, e);
		}
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
										  DomainObject domainObject, boolean isLoadIntoProgram, boolean mirrorFsLayout) {
		List<Option> list =
			super.getDefaultOptions(provider, loadSpec, domainObject, isLoadIntoProgram, mirrorFsLayout);

		list.add(booleanOption(AUTOLOAD_MAPS_OPTION_NAME, true, Loader.COMMAND_LINE_ARG_PREFIX + "-autoloadMaps"));
		if (moduleHeader != null || binaryType == BinaryType.DOL) {
			list.add(booleanOption(LINK_RSO, false, Loader.COMMAND_LINE_ARG_PREFIX + "-linkRso"));
		}
		list.add(booleanOption(ADD_RELOCATIONS_OPTION_NAME, moduleHeader != null, Loader.COMMAND_LINE_ARG_PREFIX + "-saveRelocations"));
		list.add(booleanOption(ADD_RESERVED_AND_HARDWAREREGISTERS, true, Loader.COMMAND_LINE_ARG_PREFIX + "-addSystemMemorySections"));
		list.add(booleanOption(SPECIFY_BINARY_MEM_ADDRESSES, false, Loader.COMMAND_LINE_ARG_PREFIX + "-specifyFileMemAddrs"));

		return list;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options, Program program) {

		// TODO: If this loader has custom options, validate them here.  Not all options require
		// validation.

		return super.validateOptions(provider, loadSpec, options, program);
	}
}
