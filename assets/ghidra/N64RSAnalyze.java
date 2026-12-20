// N64 Recomp Studio: Ghidra pass over an N64 game.
// analyzeHeadless <dir> <name> -import <rom.z64> -loader BinaryLoader -processor MIPS:BE:64:64-32addr
//   -noanalysis -scriptPath <this dir> -postScript N64RSAnalyze.java <in.json> <out.json> [decompDir]
// in.json: { "names": {"0x80001234": "osContInit", ...},
//            "sections": [ { "name", "rom", "vram", "size", "starts": [vram...] } ] }
// Every section becomes a memory block at its RAM address (overlays that share
// an address get an overlay space each). Ghidra follows the code from the section
// start and from the Studio's function starts, and writes back what it found:
// each function's real extent, starts that are really inside another function,
// and places where the flow runs into something that is not an instruction.
// With decompDir it also writes the decompiled C of every section.
//@category N64RS

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.lang.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.util.task.TaskMonitor;
import com.google.gson.*;
import java.io.*;
import java.nio.file.*;
import java.util.*;

public class N64RSAnalyze extends GhidraScript {
    static class Sec { String name; long rom, vram, size; List<Long> starts = new ArrayList<>(); Map<Long, String> fnames = new HashMap<>(); List<long[]> ranges = new ArrayList<>(); List<Long> extra = new ArrayList<>(); MemoryBlock block; AddressSpace space; }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        JsonObject in = JsonParser.parseString(Files.readString(Path.of(args[0]))).getAsJsonObject();
        String outPath = args[1];
        String decompDir = args.length > 2 ? args[2] : null;
        Program p = currentProgram;
        Memory mem = p.getMemory();
        byte[] rom = Files.readAllBytes(Path.of(p.getExecutablePath().replaceFirst("^/([A-Za-z]:)", "$1")));
        for (MemoryBlock b : mem.getBlocks()) mem.removeBlock(b, monitor);

        Map<String, String> names = new HashMap<>();
        if (in.has("names")) for (Map.Entry<String, JsonElement> e : in.getAsJsonObject("names").entrySet()) names.put(e.getKey().toLowerCase(), e.getValue().getAsString());

        List<Sec> secs = new ArrayList<>();
        AddressSpace def = p.getAddressFactory().getDefaultAddressSpace();
        AddressSet mainSet = new AddressSet();
        Set<Long> allTargets = new TreeSet<>();
        for (JsonElement el : in.getAsJsonArray("sections")) {
            JsonObject o = el.getAsJsonObject();
            Sec s = new Sec();
            s.name = o.get("name").getAsString();
            s.rom = o.get("rom").getAsLong(); s.vram = o.get("vram").getAsLong(); s.size = o.get("size").getAsLong();
            if (o.has("starts")) for (JsonElement x : o.getAsJsonArray("starts")) s.starts.add(x.getAsLong());
            if (o.has("functions")) for (JsonElement x : o.getAsJsonArray("functions")) {
                JsonObject fo = x.getAsJsonObject();
                long v = fo.get("vram").getAsLong();
                s.starts.add(v);
                if (fo.has("size")) s.ranges.add(new long[] { v, v + fo.get("size").getAsLong() });
                s.fnames.put(v, fo.get("name").getAsString());
            }
            if (s.rom < 0 || s.rom + s.size > rom.length || s.size <= 0) continue;
            Address a = def.getAddress(s.vram);
            AddressSet want = new AddressSet(a, a.add(s.size - 1));
            boolean overlay = mainSet.intersects(want);
            s.block = mem.createInitializedBlock(s.name, a, new ByteArrayInputStream(rom, (int) s.rom, (int) s.size), s.size, monitor, overlay);
            s.block.setExecute(true); s.block.setRead(true); s.block.setWrite(true);
            s.space = s.block.getStart().getAddressSpace();
            if (!overlay) mainSet.add(want);
            // in the code the Studio lists: every j/jal target in the section (the recompiler
            // gives each one a function) and the code after each return
            Set<Long> ex = new TreeSet<>();
            for (long[] r : s.ranges) {
                long lo = Math.max(r[0], s.vram), hi = Math.min(r[1], s.vram + s.size);
                for (long v = lo; v + 4 <= hi; v += 4) {
                    int off = (int) (s.rom + (v - s.vram));
                    long x = ((rom[off] & 0xFFL) << 24) | ((rom[off + 1] & 0xFFL) << 16) | ((rom[off + 2] & 0xFFL) << 8) | (rom[off + 3] & 0xFFL);
                    int op = (int) (x >>> 26);
                    if (op == 2 || op == 3) {
                        long t = ((v + 4) & 0xF0000000L) | ((x & 0x3FFFFFFL) << 2);
                        if (t >= s.vram && t < s.vram + s.size) ex.add(t);
                        else allTargets.add(t); // in another section: an overlay jumping into another
                    } else if (x == 0x03E00008L) {
                        long t = v + 8;
                        while (t + 4 <= s.vram + s.size) {
                            int o2 = (int) (s.rom + (t - s.vram));
                            if (rom[o2] != 0 || rom[o2 + 1] != 0 || rom[o2 + 2] != 0 || rom[o2 + 3] != 0) break;
                            t += 4;
                        }
                        if (t < hi) ex.add(t);
                    }
                }
            }
            s.extra.addAll(ex);
            secs.add(s);
        }
        for (Sec s : secs) for (long t : allTargets) if (t >= s.vram && t < s.vram + s.size) s.extra.add(t);
        // Ghidra decides some N64 functions never return (an error handler that loops) and then
        // clears the code after every call to them: that is real code here
        for (String opt : new String[] { "Non-Returning Functions - Discovered" }) {
            try { setAnalysisOption(p, opt, "false"); } catch (Exception e) { println("N64RS: no analysis option " + opt); }
        }
        {
            FunctionManager fm = p.getFunctionManager();
            Listing listing = p.getListing();
            // pass 1: flow from each section's start and from every call the code makes
            for (Sec s : secs) {
                Address a = s.space.getAddress(s.vram);
                new DisassembleCommand(a, null, true).applyTo(p, monitor);
                makeFunction(p, a, s.vram, names, s);
            }
            analyzeChanges(p);
            // pass 2..: the Studio's starts that the flow has not reached (pointer tables, callbacks)
            for (int round = 0; round < 4; round++) {
                int added = 0;
                for (Sec s : secs) {
                    for (long v : s.starts) {
                        if (v < s.vram || v >= s.vram + s.size) continue;
                        Address a = s.space.getAddress(v);
                        if (fm.getFunctionContaining(a) != null) continue;
                        if (listing.getInstructionAt(a) == null) {
                            if (listing.getDefinedDataContaining(a) != null) continue;
                            new DisassembleCommand(a, null, true).applyTo(p, monitor);
                        }
                        if (listing.getInstructionAt(a) != null && makeFunction(p, a, v, names, s)) added++;
                    }
                }
                analyzeChanges(p);
                if (added == 0) break;
            }
            // then the jump/call targets and the code after returns that nothing has reached yet
            int extraAdded = 0;
            for (Sec s : secs) {
                for (long v : s.extra) {
                    Address a = s.space.getAddress(v);
                    if (fm.getFunctionContaining(a) != null || listing.getDefinedDataContaining(a) != null) continue;
                    if (listing.getInstructionAt(a) == null) new DisassembleCommand(a, null, true).applyTo(p, monitor);
                    if (listing.getInstructionAt(a) != null && makeFunction(p, a, v, names, s)) extraAdded++;
                }
            }
            analyzeChanges(p);
            println("N64RS: " + extraAdded + " more functions from jump targets and code after returns");
        }

        // the Studio's names (and libultra's) on every function the flow made
        for (Sec s : secs) for (Map.Entry<Long, String> e : s.fnames.entrySet()) {
            Function f = p.getFunctionManager().getFunctionAt(s.space.getAddress(e.getKey()));
            String nm = names.getOrDefault(String.format("0x%08x", e.getKey()), e.getValue());
            if (f != null && f.getSymbol().getSource() == SourceType.DEFAULT) {
                try { f.setName(nm, SourceType.IMPORTED); } catch (Exception ex) { }
            }
        }
        // results
        FunctionManager fm = p.getFunctionManager();
        Listing listing = p.getListing();
        BookmarkManager bm = p.getBookmarkManager();
        JsonObject out = new JsonObject();
        JsonArray osecs = new JsonArray();
        for (Sec s : secs) {
            JsonObject os = new JsonObject();
            os.addProperty("name", s.name);
            os.addProperty("vram", s.vram);
            JsonArray fns = new JsonArray();
            AddressSet secSet = new AddressSet(s.block.getStart(), s.block.getEnd());
            for (Function f : fm.getFunctions(secSet, true)) {
                JsonObject of = new JsonObject();
                of.addProperty("entry", f.getEntryPoint().getOffset());
                of.addProperty("name", f.getName());
                long lo = f.getBody().getMinAddress().getOffset(), hi = f.getBody().getMaxAddress().getOffset() + 1;
                of.addProperty("lo", lo);
                of.addProperty("hi", hi);
                JsonArray rs = new JsonArray();
                for (AddressRange r : f.getBody()) { JsonArray x = new JsonArray(); x.add(r.getMinAddress().getOffset()); x.add(r.getMaxAddress().getOffset() + 1); rs.add(x); }
                of.add("ranges", rs);
                // calls into it (a start the code calls is a start for sure)
                int calls = 0;
                for (Reference r : p.getReferenceManager().getReferencesTo(f.getEntryPoint())) if (r.getReferenceType().isCall()) calls++;
                of.addProperty("calls", calls);
                fns.add(of);
            }
            os.add("functions", fns);
            // Studio starts that are inside a function and not its entry
            JsonArray inside = new JsonArray();
            for (long v : s.starts) {
                if (v < s.vram || v >= s.vram + s.size) continue;
                Address a = s.space.getAddress(v);
                Function f = fm.getFunctionContaining(a);
                if (f != null && !f.getEntryPoint().equals(a)) {
                    boolean called = false;
                    for (Reference r : p.getReferenceManager().getReferencesTo(a)) if (r.getReferenceType().isCall() || r.getReferenceType().isData()) called = true;
                    if (called) continue;
                    JsonArray x = new JsonArray(); x.add(v); x.add(f.getEntryPoint().getOffset()); inside.add(x);
                }
            }
            os.add("inside", inside);
            // calls that land inside a function (a second way in): the recompiler needs a function
            // there that runs to where the one around it ends
            JsonArray mid = new JsonArray();
            Set<Long> seenMid = new HashSet<>();
            ReferenceManager rm = p.getReferenceManager();
            for (Address src : rm.getReferenceSourceIterator(secSet, true)) {
                for (Reference r : rm.getReferencesFrom(src)) {
                    RefType rt = r.getReferenceType();
                    if (!rt.isCall() && !rt.isJump()) continue;
                    Address t = r.getToAddress();
                    // (a target written as a plain RAM address means this overlay's copy)
                    if (!t.getAddressSpace().equals(s.space) && t.getOffset() >= s.vram && t.getOffset() < s.vram + s.size) t = s.space.getAddress(t.getOffset());
                    if (!secSet.contains(t)) continue;
                    Function f = fm.getFunctionContaining(t);
                    // a jump within one function is a branch; from another function it is a tail call
                    if (!rt.isCall()) {
                        Function from = fm.getFunctionContaining(src);
                        if (from != null && from.equals(f)) continue;
                    }
                    if (f == null || f.getEntryPoint().equals(t) || !seenMid.add(t.getOffset())) continue;
                    JsonArray x = new JsonArray(); x.add(t.getOffset()); x.add(f.getEntryPoint().getOffset()); x.add(f.getBody().getMaxAddress().getOffset() + 1);
                    mid.add(x);
                }
            }
            os.add("midcalls", mid);
            // flow that ran into a bad instruction
            JsonArray bad = new JsonArray();
            Iterator<Bookmark> it = bm.getBookmarksIterator(BookmarkType.ERROR);
            while (it.hasNext()) {
                Bookmark b = it.next();
                if (!secSet.contains(b.getAddress())) continue;
                JsonObject ob = new JsonObject();
                ob.addProperty("at", b.getAddress().getOffset());
                ob.addProperty("why", b.getComment());
                bad.add(ob);
            }
            os.add("bad", bad);
            osecs.add(os);
        }
        out.add("sections", osecs);
        Files.writeString(Path.of(outPath), new GsonBuilder().create().toJson(out));
        println("N64RS: wrote " + outPath);

        if (decompDir != null) decompile(p, secs, decompDir);
    }

    private boolean makeFunction(Program p, Address a, long v, Map<String, String> names, Sec s) {
        if (p.getFunctionManager().getFunctionAt(a) != null) return false;
        String nm = names.get(String.format("0x%08x", v));
        if (nm == null) nm = s.fnames.get(v);
        CreateFunctionCmd c = new CreateFunctionCmd(nm, a, null, SourceType.IMPORTED);
        return c.applyTo(p, monitor);
    }

    private void decompile(Program p, List<Sec> secs, String dir) throws Exception {
        Files.createDirectories(Path.of(dir));
        DecompInterface d = new DecompInterface();
        d.setOptions(new DecompileOptions());
        d.toggleCCode(true);
        d.toggleSyntaxTree(false);
        d.openProgram(p);
        FunctionManager fm = p.getFunctionManager();
        int total = 0, ok = 0;
        for (Sec s : secs) {
            for (Map.Entry<Long, String> e : s.fnames.entrySet()) {
                if (monitor.isCancelled()) break;
                Function f = fm.getFunctionAt(s.space.getAddress(e.getKey()));
                if (f == null) continue;
                String nm = e.getValue().replaceAll("[^A-Za-z0-9_.$]", "_");
                Path out = Path.of(dir, nm + ".c");
                if (Files.exists(out)) continue; // the same name in two overlays: the first one
                DecompileResults r = d.decompileFunction(f, 30, monitor);
                total++;
                if (r == null || !r.decompileCompleted() || r.getDecompiledFunction() == null) continue;
                String hdr = String.format("// %s: %s @ 0x%08X (ROM 0x%X). Decompiled by Ghidra: a reading aid, not built.%n", s.name, e.getValue(), e.getKey(), s.rom + (e.getKey() - s.vram));
                Files.writeString(out, hdr + r.getDecompiledFunction().getC());
                ok++;
            }
        }
        d.dispose();
        println("N64RS: decompiled " + ok + " of " + total + " functions into " + dir);
    }
}
