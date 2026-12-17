package gamecubeloader.rso;

import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.reloc.Relocation.Status;

import java.nio.ByteBuffer;

/** Applies PowerPC relocations at their exact file-relative byte offsets. */
final class RSORelocator {
    private static final int ADDR32 = 1, ADDR24 = 2, ADDR16 = 3, LO = 4, HI = 5, HA = 6;
    private static final int ADDR14 = 7, ADDR14_TAKEN = 8, ADDR14_NOT_TAKEN = 9;
    private static final int REL24 = 10, REL14 = 11, REL14_TAKEN = 12, REL14_NOT_TAKEN = 13;
    private static final int UADDR32 = 24, UADDR16 = 25, REL32 = 26;

    static int width(int type) {
        return switch (type) {
            case ADDR16, LO, HI, HA, UADDR16 -> 2;
            case ADDR32, ADDR24, ADDR14, ADDR14_TAKEN, ADDR14_NOT_TAKEN, REL24, REL14,
                REL14_TAKEN, REL14_NOT_TAKEN, UADDR32, REL32 -> 4;
            default -> 1;
        };
    }

    static boolean branch(int type) {
        return type == ADDR24 || (type >= ADDR14 && type <= REL14_NOT_TAKEN);
    }

    static void apply(Program program, Address site, RSOModule.Relocation reloc, Address target,
            String name, MessageLog log, boolean save) throws MemoryAccessException {
        var memory = program.getMemory();
        int type = reloc.type();
        int length = width(type);
        int value = (int) (target.getOffset() + reloc.addend());
        int relative = value - (int) site.getOffset();
        var status = Status.APPLIED;
        byte[] original = new byte[length];
        if (memory.getBytes(site, original) != length) {
            throw new MemoryAccessException("Truncated RSO relocation at " + site);
        }
        if (length == 1) {
            status = Status.UNSUPPORTED;
        } else if (length == 2) {
            int half = switch (type) {
                case HI -> value >>> 16;
                case HA -> (value + 0x8000) >>> 16;
                default -> value;
            };
            memory.setShort(site, (short) half, true);
        } else if (branch(type)) {
            int delta = type >= REL24 ? relative : value;
            int mask = type == ADDR24 || type == REL24 ? 0x03fffffc : 0xfffc;
            int range = (mask + 4) >>> 1;
            if ((delta & 3) != 0 || delta < -range || delta >= range) {
                status = Status.FAILURE;
            } else {
                int word = (ByteBuffer.wrap(original).getInt() & ~mask) | (delta & mask);
                if (type == ADDR14_TAKEN || type == REL14_TAKEN ||
                        type == ADDR14_NOT_TAKEN || type == REL14_NOT_TAKEN) {
                    boolean taken = type == ADDR14_TAKEN || type == REL14_TAKEN;
                    word = taken ^ (delta < 0) ? word | 0x200000 : word & ~0x200000;
                }
                memory.setInt(site, word, true);
            }
        } else {
            memory.setInt(site, type == REL32 ? relative : value, true);
        }
        if (status != Status.APPLIED) {
            log.appendMsg("RSO relocation " + type + " at " + site + " to " + name + " " + status);
        }
        if (save || status != Status.APPLIED) {
            program.getRelocationTable().add(site, status, type, new long[]{target.getOffset(), reloc.addend()},
                status == Status.APPLIED ? original : null, name);
        }
    }
}
