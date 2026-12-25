// Stands in for Ghidra's GUI in the `gui` test: a process with a project and
// a program open, which serves gd through the class the GUI's plugin does.
// Does what each line of its input says, and answers `holder: …`.
import java.io.BufferedReader;
import java.io.InputStreamReader;

import bridge.gui.Served;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;

public class Holder extends GhidraScript {
    private Program p;
    private Served served;
    private int tx;

    @Override
    public void run() throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        System.out.println("holder: ready");
        for (String line; (line = in.readLine()) != null && !line.equals("quit");) {
            String[] w = line.split(" ");
            String said;
            try {
                said = act(w);
            } catch (Exception e) {
                said = "failed: " + e;
            }
            System.out.println("holder: " + said);
        }
        if (served != null) served.close();
    }

    private String act(String[] w) throws Exception {
        switch (w[0]) {
            case "serve" -> served = new Served(state.getProject());
            case "stop" -> served.close();
            case "open" -> p = (Program) state.getProject().getProjectData().getFile("/" + w[1])
                .getDomainObject(this, false, false, monitor);
            case "release" -> p.release(this);
            case "name" -> {
                return String.valueOf(p.getSymbolTable().getPrimarySymbol(at(w[1])));
            }
            case "rename" -> {
                int t = p.startTransaction("holder's rename");
                p.getSymbolTable().getPrimarySymbol(at(w[1])).setName(w[2], SourceType.USER_DEFINED);
                p.endTransaction(t, true);
            }
            case "begin" -> tx = p.startTransaction("holder's work");
            case "end" -> p.endTransaction(tx, true);
            case "changed" -> {
                return String.valueOf(p.isChanged());
            }
            default -> throw new IllegalArgumentException(w[0]);
        }
        return "done";
    }

    private ghidra.program.model.address.Address at(String address) {
        return p.getAddressFactory().getAddress(address);
    }
}
