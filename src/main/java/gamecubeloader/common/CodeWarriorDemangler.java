package gamecubeloader.common;

import ghidra.app.util.demangler.*;
import ghidra.program.model.listing.Program;
import ghidra.util.map.TypeMismatchException;

import java.util.List;
import java.util.regex.Pattern;

/** Converts cwdemangle declarators to Ghidra symbols and preserves the full C++ spelling. */
public final class CodeWarriorDemangler implements Demangler {
    public static final String CODEWARRIOR_DEMANGLE_PROP = "DemangleCW";
    public static final String CODEWARRIOR_NO_DEMANGLE_PROP = "NoDemangleCW";
    private static final Pattern THUNK = Pattern.compile("^@-?[0-9]+@");

    private static DemangledType namespace(List<String> path) {
        DemangledType parent = null;
        for (String name : path) {
            var scope = new DemangledType(null, name, name);
            scope.setNamespace(parent);
            parent = scope;
        }
        return parent;
    }

    private static DemangledDataType type(CwDemangle.Argument arg) {
        DemangledDataType result;
        String flags = arg.flags();
        if (arg.parameters() != null) {
            var pointer = new DemangledFunctionPointer(null, arg.display());
            pointer.setReturnType(type(arg.element()));
            for (var param : arg.parameters()) {
                pointer.addParameter(type(param));
            }
            if (!arg.member().isEmpty()) {
                pointer.setMemberScope(arg.member());
            } else {
                flags = flags.replaceFirst("P", "");
            }
            result = pointer;
        } else if (arg.count() >= 0) {
            result = type(arg.element());
            result.setArray(result.getArrayDimensions() + 1);
        } else {
            var path = arg.path();
            String leaf = path.getLast();
            result = new DemangledDataType(null, arg.display(), leaf);
            result.setNamespace(namespace(path.subList(0, path.size() - 1)));
            if (leaf.equals("...")) {
                result.setVarArgs();
            }
        }
        for (int index = flags.length() - 1; index >= 0; --index) {
            switch (flags.charAt(index)) {
                case 'P' -> result.incrementPointerLevels();
                case 'R' -> result.setReference();
                case 'C' -> result.setConst();
                case 'V' -> result.setVolatile();
                case 'U' -> result.setUnsigned();
                case 'S' -> result.setSigned();
            }
        }
        return result;
    }

    /**
     * Decodes a CodeWarrior linkage name, including the numeric thunk prefix on GameCube maps.
     *
     * @param mangled original linker symbol
     * @return a function or variable, or {@code null} when the input is incomplete
     */
    public static DemangledObject demangleSymbol(String mangled) {
        if (mangled == null) {
            return null;
        }
        var thunk = THUNK.matcher(mangled);
        boolean isThunk = thunk.find();
        var symbol = CwDemangle.parse(isThunk ? mangled.substring(thunk.end()) : mangled);
        if (symbol == null) {
            return null;
        }
        String display = symbol.display();
        var parent = namespace(symbol.scope());
        DemangledObject value;
        if (!symbol.local().isEmpty()) {
            String owner = display.substring(0, display.length() - symbol.local().length() - 2);
            int offset = symbol.scope().isEmpty() ? 0 : String.join("::", symbol.scope()).length() + 2;
            var scope = new DemangledType(null, owner, owner.substring(offset));
            scope.setNamespace(parent);
            parent = scope;
            value = new DemangledVariable(mangled, display, symbol.local());
        } else if (symbol.arguments() == null) {
            value = new DemangledVariable(mangled, display, symbol.name());
        } else {
            var function = new DemangledFunction(mangled, display, symbol.name());
            function.setCallingConvention(parent == null ? "__stdcall" : "__thiscall");
            function.setThunk(isThunk);
            function.setOverloadedOperator(symbol.name().startsWith("operator"));
            if (symbol.constant()) {
                function.setTrailingConst();
            }
            if (symbol.result() != null) {
                function.setReturnType(type(symbol.result()));
            }
            for (var arg : symbol.arguments()) {
                function.addParameter(new DemangledParameter(type(arg)));
            }
            value = function;
        }
        value.setNamespace(parent);
        value.setRawDemangledString(display);
        return value;
    }

    @Override
    public boolean canDemangle(Program program) {
        try {
            var properties = program.getUsrPropertyManager();
            return (program.getLanguageID().getIdAsString().equals("PowerPC:BE:32:Gekko_Broadway") ||
                properties.getVoidPropertyMap(CODEWARRIOR_DEMANGLE_PROP) != null) &&
                properties.getVoidPropertyMap(CODEWARRIOR_NO_DEMANGLE_PROP) == null;
        } catch (TypeMismatchException ex) {
            return false;
        }
    }

    @Override
    public DemangledObject demangle(MangledContext context) {
        DemangledObject result = demangleSymbol(context.getMangled());
        if (result != null) {
            result.setMangledContext(context);
        }
        return result;
    }

    @Override
    public DemangledObject demangle(String mangled) {
        return demangleSymbol(mangled);
    }
}
