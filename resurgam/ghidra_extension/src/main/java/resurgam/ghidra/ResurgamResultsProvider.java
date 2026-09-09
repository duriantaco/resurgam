/*
 * Licensed under the Apache License, Version 2.0.
 */
package resurgam.ghidra;

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.regex.Pattern;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingWorker;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;

import docking.WindowPosition;
import docking.widgets.table.GTable;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.Msg;

final class ResurgamResultsProvider extends ComponentProviderAdapter {

	private final ResurgamResultsPlugin plugin;
	private final JPanel component = new JPanel(new BorderLayout());
	private final JLabel identityLabel = new JLabel("No Resurgam case loaded");
	private final JLabel statusLabel = new JLabel("Open a prepared program to load case results.");
	private final JButton reloadButton = new JButton("Reload snapshot");
	private final JTabbedPane tabs = new JTabbedPane();
	private final Map<String, RecordTablePanel> panels = new LinkedHashMap<>();
	private final ResurgamAssistantPanel assistant = new ResurgamAssistantPanel();
	private Program program;
	private long loadGeneration;

	ResurgamResultsProvider(ResurgamResultsPlugin plugin) {
		super(plugin.getTool(), "Resurgam Results", plugin.getName());
		this.plugin = plugin;
		identityLabel.putClientProperty("html.disable", Boolean.TRUE);
		statusLabel.putClientProperty("html.disable", Boolean.TRUE);
		setDefaultWindowPosition(WindowPosition.BOTTOM);
		setWindowGroup("Core.Resurgam");
		setIntraGroupPosition(WindowPosition.BOTTOM);
		setDefaultFocusComponent(tabs);

		for (ResultsPayload.TableSpec spec : ResultsPayload.TABLES) {
			RecordTablePanel panel = new RecordTablePanel(spec.columns(), plugin);
			panels.put(spec.key(), panel);
			tabs.addTab(spec.title(), panel);
		}
		tabs.addTab("Ask", assistant);
		component.add(buildHeader(), BorderLayout.NORTH);
		component.add(tabs, BorderLayout.CENTER);
		reloadButton.addActionListener(event -> reload());
		clearTables();
	}

	private JComponent buildHeader() {
		JPanel labels = new JPanel(new BorderLayout(8, 2));
		identityLabel.setName("Resurgam case identity");
		statusLabel.setName("Resurgam results status");
		labels.add(identityLabel, BorderLayout.NORTH);
		labels.add(statusLabel, BorderLayout.SOUTH);

		JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
		actions.add(reloadButton);

		JPanel header = new JPanel(new BorderLayout(12, 0));
		header.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
		header.add(labels, BorderLayout.CENTER);
		header.add(actions, BorderLayout.EAST);
		return header;
	}

	void setProgram(Program newProgram) {
		program = newProgram;
		assistant.setProgram(newProgram);
		reload();
	}

	void setLocation(ProgramLocation location) {
		assistant.setLocation(location);
	}

	private void reload() {
		long generation = ++loadGeneration;
		Program selectedProgram = program;
		if (selectedProgram == null) {
			reloadButton.setEnabled(false);
			identityLabel.setText("No Resurgam case loaded");
			statusLabel.setText("Open a prepared program to load case results.");
			setSubTitle("");
			clearTables();
			return;
		}

		reloadButton.setEnabled(false);
		identityLabel.setText("Loading Resurgam results for " + selectedProgram.getName());
		statusLabel.setText("Verifying the local snapshot digest...");
		clearTables();

		new SwingWorker<ResultsPayload, Void>() {
			@Override
			protected ResultsPayload doInBackground() throws Exception {
				return ResultsPayload.load(selectedProgram);
			}

			@Override
			protected void done() {
				if (generation != loadGeneration || selectedProgram != program) {
					return;
				}
				reloadButton.setEnabled(true);
				try {
					showPayload(get());
				}
				catch (InterruptedException exception) {
					Thread.currentThread().interrupt();
					showError("Results loading was interrupted.", exception);
				}
				catch (ExecutionException exception) {
					Throwable cause = exception.getCause();
					showError(cause == null ? exception.getMessage() : cause.getMessage(), cause);
				}
			}
		}.execute();
	}

	private void showPayload(ResultsPayload payload) {
		identityLabel.setText("Case " + payload.caseSlug() + "  |  analysis " +
			payload.shortAnalysisId());
		statusLabel.setText(payload.totalRows() + " native rows  |  snapshot sha256:" +
			payload.sha256().substring(0, 12));
		setSubTitle(payload.caseSlug());
		for (ResultsPayload.TableSpec spec : ResultsPayload.TABLES) {
			RecordTablePanel panel = panels.get(spec.key());
			if (panel != null) {
				List<ResultRow> rows = payload.rows(spec.key());
				panel.setRows(rows);
				int index = tabs.indexOfComponent(panel);
				if (index >= 0) {
					tabs.setTitleAt(index, spec.title() + " (" + rows.size() + ")");
				}
			}
		}
	}

	private void showError(String message, Throwable cause) {
		String rendered = message == null || message.isBlank()
				? "The Resurgam results snapshot could not be loaded."
				: message;
		identityLabel.setText("Resurgam results unavailable");
		statusLabel.setText(rendered);
		setSubTitle("unavailable");
		clearTables();
		Msg.error(this, rendered, cause);
	}

	private void clearTables() {
		for (int index = 0; index < ResultsPayload.TABLES.size(); index++) {
			ResultsPayload.TableSpec spec = ResultsPayload.TABLES.get(index);
			RecordTablePanel panel = panels.get(spec.key());
			if (panel != null) {
				panel.setRows(List.of());
				tabs.setTitleAt(index, spec.title());
			}
		}
	}

	@Override
	public JComponent getComponent() {
		return component;
	}

	void dispose() {
		++loadGeneration;
		assistant.dispose();
		for (RecordTablePanel panel : panels.values()) {
			panel.dispose();
		}
		panels.clear();
		removeFromTool();
		program = null;
	}

	private static final class RecordTablePanel extends JPanel {

		private static final long serialVersionUID = 1L;
		private final ResurgamResultsPlugin plugin;
		private final ResultTableModel model;
		private final GTable table;
		private final TableRowSorter<ResultTableModel> sorter;
		private final JTextField filter = new JTextField();
		private final JTextArea details = new JTextArea();
		private final JButton navigateButton = new JButton("Go to address");

		RecordTablePanel(List<String> columns, ResurgamResultsPlugin plugin) {
			super(new BorderLayout(6, 6));
			this.plugin = plugin;
			model = new ResultTableModel(columns);
			table = new GTable(model);
			sorter = new TableRowSorter<>(model);
			table.setRowSorter(sorter);
			table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
			table.setAutoResizeMode(GTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
			table.setName("Resurgam result records");
			DefaultTableCellRenderer plainTextRenderer = new DefaultTableCellRenderer();
			plainTextRenderer.putClientProperty("html.disable", Boolean.TRUE);
			table.setDefaultRenderer(Object.class, plainTextRenderer);

			filter.setToolTipText("Filter every displayed column in this result table.");
			filter.setName("Filter Resurgam results");
			filter.getDocument().addDocumentListener(new DocumentListener() {
				@Override
				public void insertUpdate(DocumentEvent event) {
					updateFilter();
				}

				@Override
				public void removeUpdate(DocumentEvent event) {
					updateFilter();
				}

				@Override
				public void changedUpdate(DocumentEvent event) {
					updateFilter();
				}
			});

			details.setEditable(false);
			details.setLineWrap(false);
			details.setTabSize(2);
			details.setName("Selected Resurgam record JSON");
			navigateButton.setEnabled(false);
			navigateButton.addActionListener(event -> navigateSelected());
			table.getSelectionModel().addListSelectionListener(event -> {
				if (!event.getValueIsAdjusting()) {
					showSelected();
				}
			});
			table.addMouseListener(new MouseAdapter() {
				@Override
				public void mouseClicked(MouseEvent event) {
					if (event.getClickCount() == 2) {
						navigateSelected();
					}
				}
			});

			JPanel filterPanel = new JPanel(new BorderLayout(6, 0));
			filterPanel.add(new JLabel("Filter:"), BorderLayout.WEST);
			filterPanel.add(filter, BorderLayout.CENTER);

			JPanel detailHeader = new JPanel(new BorderLayout());
			detailHeader.add(new JLabel("Canonical record"), BorderLayout.WEST);
			detailHeader.add(navigateButton, BorderLayout.EAST);
			JPanel detailPanel = new JPanel(new BorderLayout(0, 4));
			detailPanel.add(detailHeader, BorderLayout.NORTH);
			detailPanel.add(new JScrollPane(details), BorderLayout.CENTER);

			JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
				new JScrollPane(table), detailPanel);
			split.setResizeWeight(0.72);
			split.setOneTouchExpandable(true);
			split.setPreferredSize(new Dimension(900, 440));

			setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
			add(filterPanel, BorderLayout.NORTH);
			add(split, BorderLayout.CENTER);
		}

		void setRows(List<ResultRow> rows) {
			model.setRows(rows);
			filter.setText("");
			details.setText("");
			navigateButton.setEnabled(false);
		}

		private void updateFilter() {
			String query = filter.getText().strip();
			sorter.setRowFilter(query.isEmpty() ? null
					: RowFilter.regexFilter("(?iu)" + Pattern.quote(query)));
		}

		private ResultRow selectedRow() {
			int viewRow = table.getSelectedRow();
			if (viewRow < 0) {
				return null;
			}
			int modelRow = table.convertRowIndexToModel(viewRow);
			return model.row(modelRow);
		}

		private void showSelected() {
			ResultRow row = selectedRow();
			if (row == null) {
				details.setText("");
				navigateButton.setEnabled(false);
				return;
			}
			details.setText(row.detail());
			details.setCaretPosition(0);
			navigateButton.setEnabled(row.address() != null);
			navigateButton.setToolTipText(row.address() == null ? null : row.address());
		}

		private void navigateSelected() {
			ResultRow row = selectedRow();
			if (row != null && row.address() != null) {
				plugin.navigateTo(row.address());
			}
		}

		void dispose() {
			table.dispose();
		}
	}

	private static final class ResultTableModel extends AbstractTableModel {

		private static final long serialVersionUID = 1L;
		private final List<String> columns;
		private List<ResultRow> rows = List.of();

		ResultTableModel(List<String> columns) {
			this.columns = List.copyOf(columns);
		}

		void setRows(List<ResultRow> values) {
			rows = List.copyOf(new ArrayList<>(values));
			fireTableDataChanged();
		}

		ResultRow row(int index) {
			return rows.get(index);
		}

		@Override
		public int getRowCount() {
			return rows.size();
		}

		@Override
		public int getColumnCount() {
			return columns.size();
		}

		@Override
		public String getColumnName(int column) {
			return columns.get(column);
		}

		@Override
		public Object getValueAt(int row, int column) {
			return rows.get(row).cells().get(column);
		}
	}
}
