package gamecubeloader.common;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Java port of Luke Street's cwdemangle 1.0.0, revision 852fb537c44e21f6deea09e331a60edd06d22604.
 * Adapted under Apache-2.0 to preserve declarators and scope boundaries for Ghidra.
 *
 * @see <a href="https://github.com/encounter/cwdemangle">cwdemangle</a>
 */
public final class CwDemangle {
    public record Argument(String prefix, String suffix, String flags, List<String> path, int count,
            Argument element, List<Argument> parameters, String member) {
        String display() {
            return prefix + suffix;
        }
    }

    public record Symbol(List<String> scope, String name, List<Argument> arguments, Argument result,
            boolean constant, String local) {
        String display() {
            String text = scope.isEmpty() ? name : String.join("::", scope) + "::" + name;
            if (arguments != null) {
                String args = format(arguments);
                text += "(" + (args.equals("void") ? "" : args) + ")";
            }
            if (constant) {
                text += " const";
            }
            if (result != null) {
                text = result.prefix + " " + text + result.suffix;
            }
            return local.isEmpty() ? text : text + "::" + local;
        }
    }

    private record Name(String base, String template) {
        String full() {
            return base + template;
        }
    }

    private final String input;
    private int pos;
    private final int depth;

    private CwDemangle(String input, int depth) {
        require(depth <= 96);
        this.input = input;
        this.depth = depth;
    }

    /**
     * Parses one complete symbol with the default DTK options.
     *
     * @param symbol CodeWarrior linker name
     * @return the decoded symbol, or {@code null} for an incomplete or unrecognized name
     */
    public static Symbol parse(String symbol) {
        if (symbol == null || !symbol.contains("__") || symbol.length() > 65536 ||
                symbol.chars().anyMatch(c -> c > 127 || c == 0)) {
            return null;
        }
        try {
            return new CwDemangle(symbol, 0).symbol();
        } catch (IllegalArgumentException ex) {
            return null;
        }
    }

    private static void require(boolean condition) {
        if (!condition) {
            throw new IllegalArgumentException("Invalid CodeWarrior symbol");
        }
    }

    private char peek() {
        return pos < input.length() ? input.charAt(pos) : 0;
    }

    private boolean consume(String token) {
        if (!input.startsWith(token, pos)) {
            return false;
        }
        pos += token.length();
        return true;
    }

    private int digits() {
        int begin = pos;
        while (peek() >= '0' && peek() <= '9') {
            ++pos;
        }
        require(begin != pos);
        return Integer.parseInt(input, begin, pos, 10);
    }

    private static String format(List<Argument> args) {
        return args.stream().map(Argument::display).collect(Collectors.joining(", "));
    }

    private Name template(String encoded) {
        int left = encoded.indexOf('<');
        if (left < 0) {
            return new Name(encoded, "");
        }
        int right = encoded.lastIndexOf('>');
        require(right > left);
        var parser = new CwDemangle(encoded.substring(left + 1, right), depth + 1);
        var args = new ArrayList<Argument>();
        while (parser.peek() != 0) {
            args.add(parser.argument(0));
            if (parser.peek() != 0) {
                require(parser.consume(","));
            }
        }
        return new Name(encoded.substring(0, left), "<" + format(args) + ">");
    }

    private Name component() {
        int length = digits();
        require(length > 0 && length <= input.length() - pos);
        int begin = pos;
        pos += length;
        return template(input.substring(begin, pos));
    }

    private List<Name> qualified() {
        int count = 1;
        if (consume("Q")) {
            count = peek() - '0';
            require(count >= 1 && count <= 9);
            ++pos;
        }
        var names = new ArrayList<Name>(count);
        for (int i = 0; i < count; ++i) {
            names.add(component());
        }
        return names;
    }

    private List<Argument> arguments(int level) {
        var args = new ArrayList<Argument>();
        while (peek() != 0 && peek() != '_' && peek() != ',') {
            args.add(argument(level));
        }
        return args;
    }

    /** Keeps the two halves of a C++ declarator separate for array and callback return types. */
    private Argument argument(int level) {
        require(depth + level < 96);
        int begin = pos;
        StringBuilder prefix = new StringBuilder();
        StringBuilder suffix = new StringBuilder();
        while ("PRCVUS".indexOf(peek()) >= 0) {
            require(pos - begin < 128);
            char qualifier = input.charAt(pos++);
            switch (qualifier) {
                case 'P', 'R' -> {
                    String pointer = qualifier == 'P' ? "*" : "&";
                    suffix.insert(0, prefix.isEmpty() ? pointer : pointer + " " + prefix.toString().stripTrailing());
                    prefix.setLength(0);
                }
                case 'C' -> prefix.append("const ");
                case 'V' -> prefix.append("volatile ");
                case 'U' -> prefix.append("unsigned ");
                case 'S' -> prefix.append("signed ");
            }
        }
        String flags = input.substring(begin, pos);
        String pre = prefix.toString();
        String post = suffix.toString();
        String member = "";
        if (consume("M")) {
            member = String.join("::", qualified().stream().map(Name::full).toList());
            pre = member + "::*" + pre;
            require(peek() == 'F');
        }
        if (consume("F")) {
            boolean constant = false;
            if (!member.isEmpty()) {
                constant = consume("PCvPCv");
                require(constant || consume("PCvPv"));
            } else {
                require(post.startsWith("*"));
                post = post.substring(1).stripLeading();
                pre = "*" + pre;
            }
            var params = arguments(level + 1);
            require(consume("_"));
            var result = argument(level + 1);
            return new Argument(result.prefix + " (" + pre + post,
                ")(" + format(params) + ")" + (constant ? " const" : "") + result.suffix,
                flags, List.of(), -1, result, params, member);
        }
        if (consume("A")) {
            int count = digits();
            require(consume("_"));
            var element = argument(level + 1);
            return new Argument(pre + element.prefix + (post.isEmpty() ? "" : "(" + post + ")"),
                "[" + count + "]" + element.suffix, flags, List.of(), count, element, null, "");
        }
        List<String> path;
        if (consume("-")) {
            path = List.of("-" + literal());
        } else if (Character.isDigit(peek())) {
            int start = pos;
            String number = literal();
            if (peek() == 0 || peek() == ',') {
                path = List.of(number);
            } else {
                pos = start;
                path = List.of(component().full());
            }
        } else if (peek() == 'Q') {
            path = qualified().stream().map(Name::full).toList();
        } else {
            String type = switch (peek()) {
                case 'i' -> "int";
                case 'b' -> "bool";
                case 'c' -> "char";
                case 's' -> "short";
                case 'l' -> "long";
                case 'x' -> "long long";
                case 'f' -> "float";
                case 'd' -> "double";
                case 'w' -> "wchar_t";
                case 'v' -> "void";
                case 'e' -> "...";
                default -> throw new IllegalArgumentException("Unknown CodeWarrior type");
            };
            ++pos;
            path = List.of(type);
        }
        return new Argument(pre + String.join("::", path) + post, "", flags, path, -1, null, null, "");
    }

    private String literal() {
        int start = pos;
        while (Character.isDigit(peek())) {
            ++pos;
        }
        require(pos > start);
        return Long.toUnsignedString(Long.parseUnsignedLong(input, start, pos, 10));
    }

    private int split(boolean special) {
        int start = pos;
        if (special && consume("op")) {
            argument(0);
        }
        int nesting = 0;
        for (int i = pos; i < input.length() - 1; ++i) {
            char c = input.charAt(i);
            if (c == '<') {
                ++nesting;
            } else if (c == '>') {
                require(--nesting >= 0);
            } else if (c == '_' && input.charAt(i + 1) == '_' && nesting == 0) {
                while (i + 2 < input.length() && input.charAt(i + 2) == '_') {
                    ++i;
                }
                if (special && input.substring(start, i).equals("init")) {
                    i = input.indexOf("__", i + 2);
                    require(i >= 0);
                }
                return i;
            }
        }
        throw new IllegalArgumentException("Missing CodeWarrior name separator");
    }

    private Symbol symbol() {
        if (input.startsWith("@GUARD@") || input.startsWith("@LOCAL@")) {
            int end = input.lastIndexOf('@');
            require(end > 7);
            var fn = new CwDemangle(input.substring(7, end), depth + 1).symbol();
            String local = input.substring(end + 1) + (input.startsWith("@GUARD@") ? " guard" : "");
            return new Symbol(fn.scope, fn.name, fn.arguments, fn.result, fn.constant, local);
        }
        boolean special = consume("__");
        int start = pos;
        int separator = split(special);
        String raw = input.substring(start, separator);
        String local = "";
        int dollar = raw.indexOf('$');
        if (dollar >= 0) {
            int second = raw.indexOf('$', dollar + 1);
            require(second > dollar && raw.startsWith("localstatic", dollar + 1));
            local = raw.substring(0, dollar);
            if (local.equals("init")) {
                local = raw.substring(dollar + 1, second) + " guard";
            }
            raw = raw.substring(second + 1);
        }
        pos = separator + 2;
        List<Name> path = peek() == 'F' ? List.of() : qualified();
        String owner = path.isEmpty() ? "" : path.getLast().base;
        String name = special ? specialName(raw, owner) : template(raw).full();
        boolean constant = consume("C");
        var args = consume("F") ? arguments(0) : null;
        var result = consume("_") ? argument(0) : null;
        require(peek() == 0 && !name.isEmpty());
        return new Symbol(path.stream().map(Name::full).toList(), name, args, result, constant, local);
    }

    private String specialName(String raw, String owner) {
        if (raw.startsWith("op")) {
            var parser = new CwDemangle(raw.substring(2), depth + 1);
            String target = parser.argument(0).display();
            require(parser.peek() == 0);
            return "operator " + target;
        }
        Name operation = template(raw);
        String name = switch (operation.base) {
            case "ct" -> owner;
            case "dt" -> "~" + owner;
            case "vt" -> "__vtable";
            case "nw" -> "operator new";
            case "nwa" -> "operator new[]";
            case "dl" -> "operator delete";
            case "dla" -> "operator delete[]";
            case "pl" -> "operator+";
            case "mi" -> "operator-";
            case "ml" -> "operator*";
            case "dv" -> "operator/";
            case "md" -> "operator%";
            case "er" -> "operator^";
            case "ad" -> "operator&";
            case "or" -> "operator|";
            case "co" -> "operator~";
            case "nt" -> "operator!";
            case "as" -> "operator=";
            case "lt" -> "operator<";
            case "gt" -> "operator>";
            case "apl" -> "operator+=";
            case "ami" -> "operator-=";
            case "amu" -> "operator*=";
            case "adv" -> "operator/=";
            case "amd" -> "operator%=";
            case "aer" -> "operator^=";
            case "aad" -> "operator&=";
            case "aor" -> "operator|=";
            case "ls" -> "operator<<";
            case "rs" -> "operator>>";
            case "ars" -> "operator>>=";
            case "als" -> "operator<<=";
            case "eq" -> "operator==";
            case "ne" -> "operator!=";
            case "le" -> "operator<=";
            case "ge" -> "operator>=";
            case "aa" -> "operator&&";
            case "oo" -> "operator||";
            case "pp" -> "operator++";
            case "mm" -> "operator--";
            case "cm" -> "operator,";
            case "rm" -> "operator->*";
            case "rf" -> "operator->";
            case "cl" -> "operator()";
            case "vc" -> "operator[]";
            default -> "__" + operation.base;
        };
        return name + operation.template;
    }
}
