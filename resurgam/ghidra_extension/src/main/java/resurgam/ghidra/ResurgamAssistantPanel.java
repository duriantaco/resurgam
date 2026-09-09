/*
 * Licensed under the Apache License, Version 2.0.
 */
package resurgam.ghidra;

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ExecutionException;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingWorker;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;

final class ResurgamAssistantPanel extends JPanel {

	private static final long serialVersionUID = 1L;
	private static final int MAX_TRANSCRIPT_CHARACTERS = 128 * 1024;
	private final JLabel status = new JLabel("Open a prepared program to enable Ask Resurgam.");
	private final JLabel context = new JLabel("No function selected");
	private final JTextArea transcript = new JTextArea();
	private final JTextArea question = new JTextArea(3, 48);
	private final JButton ask = new JButton("Ask about this function");
	private final JButton reset = new JButton("Clear conversation");
	private final List<AssistantClient.Message> history = new ArrayList<>();
	private AssistantClient client;
	private Program program;
	private String functionId;
	private String functionLabel;
	private boolean configured;
	private long generation;
	private long conversationGeneration;

	ResurgamAssistantPanel() {
		super(new BorderLayout(6, 6));
		setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
		status.putClientProperty("html.disable", Boolean.TRUE);
		context.putClientProperty("html.disable", Boolean.TRUE);
		transcript.setEditable(false);
		transcript.setLineWrap(true);
		transcript.setWrapStyleWord(true);
		transcript.setName("Resurgam assistant conversation");
		question.setLineWrap(true);
		question.setWrapStyleWord(true);
		question.setName("Ask Resurgam question");
		ask.setEnabled(false);
		ask.addActionListener(event -> ask());
		reset.addActionListener(event -> clearConversation());

		JPanel labels = new JPanel(new BorderLayout(6, 2));
		labels.add(status, BorderLayout.NORTH);
		labels.add(context, BorderLayout.SOUTH);

		JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 6, 0));
		buttons.add(reset);
		buttons.add(ask);
		JPanel composer = new JPanel(new BorderLayout(6, 6));
		composer.add(new JLabel("Ask a follow-up about the selected function:"),
			BorderLayout.NORTH);
		composer.add(new JScrollPane(question), BorderLayout.CENTER);
		composer.add(buttons, BorderLayout.SOUTH);

		add(labels, BorderLayout.NORTH);
		add(new JScrollPane(transcript), BorderLayout.CENTER);
		add(composer, BorderLayout.SOUTH);
		showInitialMessage();
	}

	void setProgram(Program selectedProgram) {
		if (program == selectedProgram) {
			return;
		}
		++generation;
		closeClient();
		configured = false;
		program = selectedProgram;
		functionId = null;
		functionLabel = null;
		context.setText("No function selected");
		ask.setEnabled(false);
		clearConversation();
		if (selectedProgram == null) {
			status.setText("Open a prepared program to enable Ask Resurgam.");
			return;
		}
		ensureClient();
	}

	void setLocation(ProgramLocation location) {
		String nextId = null;
		String nextLabel = null;
		if (program != null && location != null && location.getAddress() != null) {
			Function function =
				program.getFunctionManager().getFunctionContaining(location.getAddress());
			if (function != null) {
				String entry = addressString(function.getEntryPoint());
				nextId = "function_" + safeIdentifier(entry);
				nextLabel = function.getName() + " · " + entry;
			}
		}
		if (Objects.equals(functionId, nextId)) {
			return;
		}
		functionId = nextId;
		functionLabel = nextLabel;
		clearConversation();
		if (nextId == null) {
			context.setText("Move the cursor into a function to provide exact code context.");
			ask.setEnabled(false);
			return;
		}
		context.setText("Selected function: " + nextLabel);
		ask.setEnabled(configured);
		loadContext(nextId);
	}

	private void ensureClient() {
		if (client != null) {
			return;
		}
		Program selectedProgram = program;
		if (selectedProgram == null) {
			return;
		}
		String programSha256 = selectedProgram.getExecutableSHA256();
		long selectedGeneration = ++generation;
		status.setText("Starting the process-bound Resurgam assistant service...");
		new SwingWorker<ClientState, Void>() {
			@Override
			protected ClientState doInBackground() throws Exception {
				AssistantClient selected = AssistantClient.launch(programSha256);
				try {
					return new ClientState(selected, selected.status());
				}
				catch (Exception exception) {
					selected.close();
					throw exception;
				}
			}

			@Override
			protected void done() {
				if (selectedGeneration != generation || program == null) {
					closeResult(this);
					return;
				}
				try {
					ClientState state = get();
					client = state.client();
					configured = state.status().configured();
					if (!state.status().available()) {
						status.setText("No usable operating-system keyring backend was detected.");
						append("\n\nPlease install or enable an OS keyring backend, then run:\n- " +
							String.join("\n- ", state.status().setup()) + "\n");
					}
					else if (configured) {
						status.setText("Connected to " + state.status().provider() + " · " +
							state.status().model() + " · key in " + state.status().keyring());
					}
					else {
						status.setText("Please supply your API key via the OS keyring.");
						append("\n\nSET UP AI EXPLANATION\n- " +
							String.join("\n- ", state.status().setup()) + "\n");
					}
					ask.setEnabled(configured && functionId != null);
					if (functionId != null) {
						loadContext(functionId);
					}
				}
				catch (InterruptedException exception) {
					Thread.currentThread().interrupt();
					showUnavailable("Assistant startup was interrupted.");
				}
				catch (ExecutionException exception) {
					showUnavailable(message(exception.getCause()));
				}
			}
		}.execute();
	}

	private void loadContext(String selectedFunctionId) {
		AssistantClient selectedClient = client;
		if (selectedClient == null) {
			return;
		}
		long selectedGeneration = generation;
		long selectedConversationGeneration = conversationGeneration;
		new SwingWorker<AssistantClient.Context, Void>() {
			@Override
			protected AssistantClient.Context doInBackground() throws Exception {
				return selectedClient.context(selectedFunctionId);
			}

			@Override
			protected void done() {
				if (selectedGeneration != generation ||
						selectedConversationGeneration != conversationGeneration ||
						!Objects.equals(functionId, selectedFunctionId)) {
					return;
				}
				try {
					AssistantClient.Context value = get();
					transcript.setText("WHAT THIS SELECTION ANSWERS\n" + value.question() +
						"\n\nBounded sources available: " + value.sourceCount() +
						"\nNo provider is contacted until you press Ask.\n" +
						"\nSUGGESTED QUESTIONS\n- " +
						String.join("\n- ", value.suggestions()) + "\n");
					if (!configured) {
						append("\nSUPPLY YOUR API KEY VIA THE OS KEYRING\n- " +
							"resurgam ai configure --provider openai\n- resurgam ai status\n");
					}
					transcript.setCaretPosition(0);
				}
				catch (InterruptedException exception) {
					Thread.currentThread().interrupt();
				}
				catch (ExecutionException exception) {
					append("\nContext unavailable: " + message(exception.getCause()) + "\n");
				}
			}
		}.execute();
	}

	private void ask() {
		AssistantClient selectedClient = client;
		String selectedFunctionId = functionId;
		String selectedQuestion = question.getText().strip();
		if (!configured || selectedClient == null || selectedFunctionId == null ||
				selectedQuestion.isEmpty()) {
			return;
		}
		if (selectedQuestion.length() > 4_000) {
			status.setText("Question exceeds the 4,000-character bound.");
			return;
		}
		ask.setEnabled(false);
		question.setEnabled(false);
		status.setText("Reviewing bounded evidence for " + functionLabel + "...");
		List<AssistantClient.Message> selectedHistory = List.copyOf(history);
		long selectedGeneration = generation;
		long selectedConversationGeneration = ++conversationGeneration;
		new SwingWorker<AssistantClient.Answer, Void>() {
			@Override
			protected AssistantClient.Answer doInBackground() throws Exception {
				return selectedClient.ask(selectedFunctionId, selectedHistory, selectedQuestion);
			}

			@Override
			protected void done() {
				if (selectedGeneration != generation ||
						selectedConversationGeneration != conversationGeneration ||
						!Objects.equals(functionId, selectedFunctionId)) {
					return;
				}
				question.setEnabled(true);
				try {
					AssistantClient.Answer answer = get();
					history.add(new AssistantClient.Message("user", selectedQuestion));
					history.add(new AssistantClient.Message("assistant", answer.answer()));
					while (history.size() > 12) {
						history.remove(0);
						history.remove(0);
					}
					append("\nYOU\n" + selectedQuestion + "\n\nRESURGAM\n" + answer.answer());
					if (!answer.citations().isEmpty()) {
						append("\n\nSOURCES\n- " + String.join("\n- ", answer.citations()));
					}
					if (!answer.followUps().isEmpty()) {
						append("\n\nPOSSIBLE FOLLOW-UPS\n- " +
							String.join("\n- ", answer.followUps()));
					}
					append("\n\nAI explanation · not evidence · " + answer.model() + "\n");
					question.setText("");
					status.setText("Ready · selected function " + functionLabel);
				}
				catch (InterruptedException exception) {
					Thread.currentThread().interrupt();
					status.setText("Assistant request was interrupted.");
				}
				catch (ExecutionException exception) {
					status.setText("Could not answer: " + message(exception.getCause()));
				}
				ask.setEnabled(configured && functionId != null);
			}
		}.execute();
	}

	private void clearConversation() {
		++conversationGeneration;
		history.clear();
		question.setText("");
		question.setEnabled(true);
		reset.setEnabled(true);
		ask.setEnabled(configured && functionId != null);
		if (configured) {
			status.setText(functionLabel == null
					? "Ready · move the cursor into a function"
					: "Ready · selected function " + functionLabel);
		}
		showInitialMessage();
	}

	private void showInitialMessage() {
		transcript.setText("Ask Resurgam explains the active function using verified Ghidra " +
			"output and Resurgam findings. AI output is not evidence and cannot change a finding.\n\n" +
			"No provider is contacted until you submit a question.");
		transcript.setCaretPosition(0);
	}

	private void showUnavailable(String value) {
		configured = false;
		status.setText(value);
		ask.setEnabled(false);
		append("\n\n" + value + "\nOpen this program with resurgam ghidra open, then " +
			"configure a key with resurgam ai configure --provider openai.\n");
	}

	private void append(String value) {
		transcript.append(value);
		int overflow = transcript.getDocument().getLength() - MAX_TRANSCRIPT_CHARACTERS;
		if (overflow > 0) {
			transcript.replaceRange("", 0, overflow);
		}
		transcript.setCaretPosition(transcript.getDocument().getLength());
	}

	void dispose() {
		++generation;
		closeClient();
		program = null;
	}

	private void closeClient() {
		AssistantClient selected = client;
		client = null;
		if (selected != null) {
			selected.close();
		}
	}

	private static void closeResult(SwingWorker<ClientState, Void> worker) {
		try {
			worker.get().client().close();
		}
		catch (InterruptedException exception) {
			Thread.currentThread().interrupt();
		}
		catch (ExecutionException ignored) {
			// A failed worker has no successfully launched client to close.
		}
	}

	private static String addressString(Address address) {
		return address.getAddressSpace().getName() + ":0x" +
			Long.toUnsignedString(address.getOffset(), 16);
	}

	private static String safeIdentifier(String value) {
		StringBuilder result = new StringBuilder();
		for (int index = 0; index < value.length(); index++) {
			char character = value.charAt(index);
			if ((character >= 'a' && character <= 'z') ||
					(character >= 'A' && character <= 'Z') ||
					(character >= '0' && character <= '9') || character == '_' ||
					character == '-' || character == '.') {
				result.append(character);
			}
			else {
				result.append('_');
			}
		}
		return result.toString();
	}

	private static String message(Throwable value) {
		String rendered = value == null ? null : value.getMessage();
		return rendered == null || rendered.isBlank()
				? "Resurgam assistant is unavailable."
				: rendered;
	}

	private record ClientState(AssistantClient client, AssistantClient.Status status) {
	}
}
