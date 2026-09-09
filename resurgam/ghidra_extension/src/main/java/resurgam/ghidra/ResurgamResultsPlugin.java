/*
 * Licensed under the Apache License, Version 2.0.
 */
package resurgam.ghidra;

import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;

//@formatter:off
@PluginInfo(
	status = PluginStatus.RELEASED,
	packageName = "Resurgam",
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "Display Resurgam case results",
	description = "Displays findings, evidence, graph records, claims, and coverage " +
		"from a Resurgam case in a native, address-linked CodeBrowser provider."
)
//@formatter:on
public final class ResurgamResultsPlugin extends ProgramPlugin {

	private ResurgamResultsProvider provider;

	public ResurgamResultsPlugin(PluginTool tool) {
		super(tool);
		provider = new ResurgamResultsProvider(this);
		provider.addToTool();
		provider.setVisible(true);
	}

	@Override
	protected void programActivated(Program program) {
		provider.setProgram(program);
	}

	@Override
	protected void programDeactivated(Program program) {
		provider.setProgram(null);
	}

	@Override
	protected void locationChanged(ProgramLocation location) {
		provider.setLocation(location);
	}

	void navigateTo(String addressText) {
		Program program = currentProgram;
		if (program == null) {
			tool.setStatusInfo("Open a Resurgam program before navigating.", true);
			return;
		}
		Address address = ResultsPayload.resolveAddress(program, addressText);
		if (address == null) {
			tool.setStatusInfo("Resurgam address is not present in this program: " + addressText,
				true);
			return;
		}
		if (!goTo(address)) {
			tool.setStatusInfo("Ghidra could not navigate to Resurgam address: " + addressText,
				true);
		}
	}

	@Override
	protected void dispose() {
		if (provider != null) {
			provider.dispose();
			provider = null;
		}
		super.dispose();
	}
}
