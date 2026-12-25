package bridge.gui;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.framework.main.ApplicationLevelOnlyPlugin;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.main.UtilityPluginPackage;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectListener;
import ghidra.framework.plugintool.Plugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.util.Msg;
import ghidra.util.SystemUtilities;

/** Serves the project open in Ghidra's project window to gd (`gd gui
 *  install`), from when it opens until it closes. Everything here runs on
 *  the Swing thread, so nothing waits. A released plugin of the Utility
 *  package: the project window takes it up by itself, also where its tool
 *  was saved before. */
//@formatter:off
@PluginInfo(
    status = PluginStatus.RELEASED,
    packageName = UtilityPluginPackage.NAME,
    category = PluginCategoryNames.COMMON,
    shortDescription = "gd works on the open project",
    description = "Lets gd, Ghidra's command line, work on the project open here: "
        + "its reads see and its writes change the programs the tools show."
)
//@formatter:on
public final class GdPlugin extends Plugin implements ApplicationLevelOnlyPlugin, ProjectListener {
    private Served served;

    public GdPlugin(PluginTool tool) {
        super(tool);
    }

    @Override
    protected void init() {
        if (SystemUtilities.isInHeadlessMode() || !(tool instanceof FrontEndTool front)) return;
        front.addProjectListener(this);
        if (tool.getProject() != null) projectOpened(tool.getProject());
    }

    @Override
    public void projectOpened(Project project) {
        projectClosed(project);
        try {
            served = new Served(project);
        } catch (Exception e) { // to the log: Ghidra works on without gd
            Msg.error(this, "gd can't serve " + project.getName(), e);
        }
    }

    @Override
    public void projectClosed(Project project) {
        if (served != null) served.close();
        served = null;
    }

    @Override
    protected void dispose() {
        if (tool instanceof FrontEndTool front) front.removeProjectListener(this);
        projectClosed(null);
        super.dispose();
    }
}
