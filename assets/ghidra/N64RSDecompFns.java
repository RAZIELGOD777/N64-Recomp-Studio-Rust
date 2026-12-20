// N64 Recomp Studio: decompile chosen functions from a game's existing Ghidra project.
// analyzeHeadless <proj> n64 -process -noanalysis -readOnly -scriptPath <this dir>
//   -postScript N64RSDecompFns.java <out.c> <name@0xVRAM>...
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.*;

public class N64RSDecompFns extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        PrintWriter w = new PrintWriter(new OutputStreamWriter(new FileOutputStream(a[0]), "UTF-8"));
        DecompInterface d = new DecompInterface();
        DecompileOptions o = new DecompileOptions();
        d.setOptions(o);
        d.openProgram(currentProgram);
        for (int i = 1; i < a.length; i++) {
            String[] p = a[i].split("@");
            String label = p.length > 1 ? p[0] : a[i];
            long v = Long.parseLong(p[p.length - 1].replace("0x", ""), 16);
            Address ad = toAddr(v);
            Function f = getFunctionContaining(ad);
            if (f == null) { new CreateFunctionCmd(ad).applyTo(currentProgram); f = getFunctionAt(ad); }
            w.println("// ===== " + label + " (N64 0x" + Long.toHexString(v).toUpperCase() + ") - decompiled by Ghidra");
            if (f == null) { w.println("// Ghidra has no function there (code copied to RAM at run time is not in the ROM image)."); w.println(); continue; }
            DecompileResults r = d.decompileFunction(f, 60, monitor);
            w.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// Ghidra could not decompile it: " + r.getErrorMessage());
            w.println();
        }
        d.dispose();
        w.close();
        println("N64RS: decompiled " + (a.length - 1) + " function(s)");
    }
}
