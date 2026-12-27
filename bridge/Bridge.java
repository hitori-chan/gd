package bridge;

import java.nio.file.Path;

import bridge.cmd.CCmds;
import bridge.cmd.ClassCmds;
import bridge.cmd.ConstCmds;
import bridge.cmd.DecompileCmds;
import bridge.cmd.FindCmds;
import bridge.cmd.FunctionCmds;
import bridge.cmd.ImportCmds;
import bridge.cmd.InfoCmds;
import bridge.cmd.ListingCmds;
import bridge.cmd.LvarCmds;
import bridge.cmd.MemCmds;
import bridge.cmd.NoteCmds;
import bridge.cmd.PatchCmds;
import bridge.cmd.PlaceCmds;
import bridge.cmd.ProgramCmds;
import bridge.cmd.SearchCmds;
import bridge.cmd.SymbolCmds;
import bridge.cmd.TypeCmds;
import bridge.cmd.UndoCmds;
import bridge.cmd.XrefCmds;
import bridge.code.Fingerprints;
import bridge.cxx.Calls;
import bridge.program.Outside;
import bridge.script.JavaCmds;
import bridge.script.ScriptCmds;
import bridge.work.Annotations;

import ghidra.framework.Application;
import ghidra.framework.model.Project;

/** What serves one project: its programs, the lane they are used on, the
 *  command table and the server. Main runs one in a JVM of its own,
 *  `bridge.gui` one inside Ghidra's GUI. */
public final class Bridge {
    final Programs programs;
    final Lane lane = new Lane();
    final Status status;
    final Server server;

    /** `gui`: the project and its programs are a Ghidra GUI's, which gd
     *  only visits. */
    public Bridge(Project project, Path endpointDir, String build, boolean gui) {
        programs = new Programs(project, endpointDir, build, gui);
        status = new Status(Main.API_V, build, project.getName(), Application.getApplicationVersion(), commands(), lane,
            programs, gui);
        server = new Server(endpointDir, status, programs);
    }

    private static Registry commands() {
        Registry registry = new Registry();
        ControlCmds.register(registry);
        ImportCmds.register(registry);
        InfoCmds.register(registry);
        ProgramCmds.register(registry);
        FunctionCmds.register(registry);
        Fingerprints.register(registry);
        PlaceCmds.register(registry);
        DecompileCmds.register(registry);
        ListingCmds.register(registry);
        MemCmds.register(registry);
        SymbolCmds.register(registry);
        Outside.register(registry);
        TypeCmds.register(registry);
        NoteCmds.register(registry);
        XrefCmds.register(registry);
        FindCmds.register(registry);
        Calls.register(registry);
        CCmds.register(registry);
        SearchCmds.register(registry);
        ConstCmds.register(registry);
        ClassCmds.register(registry);
        PatchCmds.register(registry);
        LvarCmds.register(registry);
        UndoCmds.register(registry);
        Annotations.register(registry);
        ScriptCmds.register(registry);
        JavaCmds.register(registry);
        return registry;
    }

    /** Answer clients from here on. */
    public void publish() throws Exception {
        server.bindAndPublish();
        server.startAcceptor();
    }

    /** Take no more clients, and close the programs. */
    void close() {
        server.close();
        try {
            lane.call(() -> {
                programs.closeAll();
                return null;
            }, 10);
        } catch (Exception e) {
            System.err.println("bridge: the open programs did not close: " + e);
        }
    }

    /** In a GUI, now and then: give up the programs gd needs no more. */
    public void tidy() throws Exception {
        if (lane.active() != null || lane.queued() > 0) return; // each request does
        lane.call(() -> {
            programs.done();
            return null;
        }, 0);
    }

    /** Leave the GUI's process: to clients the bridge is gone when this
     *  returns; a job that runs is cancelled and the programs are given up
     *  behind it, as this may be the Swing thread. Nothing is saved. */
    public void leave() {
        server.close();
        server.deletePublishedFiles();
        Server.daemon("bridge-leave", () -> {
            try {
                status.leave();
            } catch (InterruptedException e) {
                return;
            }
            close();
            lane.shutdown();
        });
    }
}
