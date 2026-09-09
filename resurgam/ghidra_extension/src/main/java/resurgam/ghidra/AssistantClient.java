/*
 * Licensed under the Apache License, Version 2.0.
 */
package resurgam.ghidra;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

final class AssistantClient implements AutoCloseable {

	private static final int MAX_RESPONSE_BYTES = 2 * 1024 * 1024;
	private static final Pattern TOKEN = Pattern.compile("[A-Za-z0-9_-]{43}");
	private static final Pattern CASE =
		Pattern.compile("[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?");
	private static final Pattern ANALYSIS = Pattern.compile("entity_[0-9a-f]{64}");
	private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
	private final Process helper;
	private final HttpClient http;
	private final URI origin;
	private final String token;
	private final String caseSlug;
	private final String analysisId;

	private AssistantClient(Process helper, URI origin, String token, String caseSlug,
			String analysisId) {
		this.helper = helper;
		this.origin = origin;
		this.token = token;
		this.caseSlug = caseSlug;
		this.analysisId = analysisId;
		http = HttpClient.newBuilder()
			.connectTimeout(Duration.ofSeconds(10))
			.followRedirects(HttpClient.Redirect.NEVER)
			.build();
	}

	static AssistantClient launch(String programSha256) throws IOException, InterruptedException {
		String python = requiredEnvironment("RESURGAM_ASSISTANT_PYTHON");
		String packageRoot = requiredEnvironment("RESURGAM_ASSISTANT_PACKAGE_ROOT");
		String workspace = requiredEnvironment("RESURGAM_ASSISTANT_WORKSPACE");
		String caseSlug = requiredEnvironment("RESURGAM_ASSISTANT_CASE");
		String analysisId = requiredEnvironment("RESURGAM_ASSISTANT_ANALYSIS");
		String artifactSha256 = requiredEnvironment("RESURGAM_ASSISTANT_ARTIFACT_SHA256");
		Path pythonPath = absoluteRegularFile(python, "assistant Python executable");
		Path packageRootPath = absoluteDirectory(packageRoot, "assistant package root");
		Path workspacePath = absoluteDirectory(workspace, "assistant workspace");
		if (!Files.isRegularFile(packageRootPath.resolve("resurgam").resolve("__init__.py"))) {
			throw new IOException("Resurgam assistant package root is invalid");
		}
		if (!CASE.matcher(caseSlug).matches()) {
			throw new IOException("Resurgam assistant case identity is invalid");
		}
		if (!ANALYSIS.matcher(analysisId).matches()) {
			throw new IOException("Resurgam assistant analysis identity is invalid");
		}
		if (!DIGEST.matcher(artifactSha256).matches() || programSha256 == null ||
				!artifactSha256.equals(programSha256.toLowerCase(Locale.ROOT))) {
			throw new IOException(
				"The active Ghidra program is not the artifact bound to this review");
		}

		ProcessBuilder builder = new ProcessBuilder(
			pythonPath.toString(), "-m", "resurgam", "ai", "serve",
			"--workspace", workspacePath.toString(),
			"--case", caseSlug,
			"--analysis", analysisId,
			"--parent-pid", Long.toString(ProcessHandle.current().pid()));
		builder.directory(packageRootPath.toFile());
		builder.redirectError(ProcessBuilder.Redirect.DISCARD);
		builder.environment().put("PYTHONUNBUFFERED", "1");
		Process process = builder.start();
		try {
			String line = readinessLine(process);
			JsonObject ready = parseObject(line, "assistant readiness");
			exactKeys(ready, Set.of("schema_version", "origin", "token", "case_slug",
				"analysis_id"), "assistant readiness");
			if (!"resurgam.assistant-loopback.v1".equals(text(ready, "schema_version")) ||
					!caseSlug.equals(text(ready, "case_slug")) ||
					!analysisId.equals(text(ready, "analysis_id"))) {
				throw new IOException("Resurgam assistant readiness is bound to another review");
			}
			String token = text(ready, "token");
			if (!TOKEN.matcher(token).matches()) {
				throw new IOException("Resurgam assistant token is invalid");
			}
			URI origin = URI.create(text(ready, "origin"));
			String rawPath = origin.getRawPath();
			if (!"http".equals(origin.getScheme()) || !"127.0.0.1".equals(origin.getHost()) ||
					origin.getUserInfo() != null || origin.getPort() < 1 || origin.getPort() > 65_535 ||
					(rawPath != null && !rawPath.isEmpty()) ||
					origin.getRawQuery() != null || origin.getRawFragment() != null) {
				throw new IOException("Resurgam assistant origin is not a loopback origin");
			}
			return new AssistantClient(process, origin, token, caseSlug, analysisId);
		}
		catch (IOException | InterruptedException | RuntimeException exception) {
			process.destroyForcibly();
			throw exception;
		}
	}

	Status status() throws IOException, InterruptedException {
		JsonObject value = get("/api/v1/cases/" + encode(caseSlug) + "/assistant/status");
		exactKeys(value, Set.of("schema_version", "available", "configured", "provider",
			"model", "keyring", "setup", "privacy"), "assistant status");
		if (!"resurgam.assistant.status.v1".equals(text(value, "schema_version"))) {
			throw new IOException("unsupported Resurgam assistant status schema");
		}
		return new Status(booleanValue(value, "available"), booleanValue(value, "configured"),
			text(value, "provider"), text(value, "model"), text(value, "keyring"),
			stringArray(value, "setup", 8), text(value, "privacy"));
	}

	Context context(String functionId) throws IOException, InterruptedException {
		String path = "/api/v1/cases/" + encode(caseSlug) + "/assistant/context" +
			"?view=code&analysis_id=" + encode(analysisId) +
			"&function_id=" + encode(functionId);
		JsonObject value = get(path);
		exactKeys(value, Set.of("schema_version", "title", "question", "context_label",
			"suggested_questions", "sources"), "assistant context");
		if (!"resurgam.assistant.context.v1".equals(text(value, "schema_version"))) {
			throw new IOException("unsupported Resurgam assistant context schema");
		}
		return new Context(text(value, "title"), text(value, "question"),
			text(value, "context_label"), stringArray(value, "suggested_questions", 8),
			citations(array(value, "sources")).size());
	}

	Answer ask(String functionId, List<Message> history, String question)
			throws IOException, InterruptedException {
		JsonObject context = new JsonObject();
		context.addProperty("view", "code");
		context.addProperty("analysis_id", analysisId);
		context.addProperty("function_id", functionId);
		JsonArray messages = new JsonArray();
		for (Message message : history) {
			JsonObject item = new JsonObject();
			item.addProperty("role", message.role());
			item.addProperty("content", message.content());
			messages.add(item);
		}
		JsonObject request = new JsonObject();
		request.add("context", context);
		request.add("history", messages);
		request.addProperty("question", question);
		JsonObject value = post(
			"/api/v1/cases/" + encode(caseSlug) + "/assistant/chat", request.toString());
		exactKeys(value, Set.of("schema_version", "authoritative", "answer", "citations",
			"follow_up_questions", "model", "context_label"), "assistant answer");
		if (!"resurgam.assistant.answer.v1".equals(text(value, "schema_version")) ||
				booleanValue(value, "authoritative")) {
			throw new IOException("unsupported or authoritative assistant answer");
		}
		return new Answer(text(value, "answer"), citations(array(value, "citations")),
			stringArray(value, "follow_up_questions", 4), text(value, "model"));
	}

	private JsonObject get(String path) throws IOException, InterruptedException {
		return request(path, null);
	}

	private JsonObject post(String path, String body) throws IOException, InterruptedException {
		return request(path, body);
	}

	private JsonObject request(String path, String body)
			throws IOException, InterruptedException {
		URI target = origin.resolve(path);
		if (!origin.getScheme().equals(target.getScheme()) ||
				!origin.getHost().equals(target.getHost()) || origin.getPort() != target.getPort()) {
			throw new IOException("assistant request escaped the loopback origin");
		}
		HttpRequest.Builder builder = HttpRequest.newBuilder(target)
			.timeout(Duration.ofSeconds(120))
			.header("Accept", "application/json")
			.header("Authorization", "Bearer " + token);
		if (body == null) {
			builder.GET();
		}
		else {
			builder.header("Content-Type", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
		}
		HttpResponse<InputStream> response =
			http.send(builder.build(), HttpResponse.BodyHandlers.ofInputStream());
		byte[] payload;
		try (InputStream input = response.body()) {
			payload = input.readNBytes(MAX_RESPONSE_BYTES + 1);
		}
		if (!target.equals(response.uri())) {
			throw new IOException("assistant response came from an unexpected origin");
		}
		if (payload.length > MAX_RESPONSE_BYTES) {
			throw new IOException("assistant response exceeds its byte bound");
		}
		String contentType = response.headers().firstValue("Content-Type").orElse("");
		String mediaType = contentType.split(";", 2)[0].strip().toLowerCase(Locale.ROOT);
		if (!"application/json".equals(mediaType)) {
			throw new IOException("assistant response is not JSON");
		}
		String rendered = new String(payload, StandardCharsets.UTF_8);
		if (response.statusCode() < 200 || response.statusCode() >= 300) {
			throw new IOException(errorMessage(rendered, response.statusCode()));
		}
		return parseObject(rendered, "assistant response");
	}

	@Override
	public void close() {
		helper.destroy();
		try {
			if (!helper.waitFor(2, TimeUnit.SECONDS)) {
				helper.destroyForcibly();
			}
		}
		catch (InterruptedException exception) {
			Thread.currentThread().interrupt();
			helper.destroyForcibly();
		}
	}

	private static String readinessLine(Process process)
			throws IOException, InterruptedException {
		InputStreamReader reader =
			new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8);
		StringBuilder result = new StringBuilder();
		long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
		while (true) {
			if (!process.isAlive()) {
				throw new IOException("Resurgam assistant helper exited before readiness");
			}
			if (System.nanoTime() >= deadline) {
				throw new IOException("Resurgam assistant helper did not become ready");
			}
			if (reader.ready()) {
				int character = reader.read();
				if (character < 0) {
					throw new IOException("Resurgam assistant readiness is invalid");
				}
				if (character == '\n') {
					int length = result.length();
					if (length > 0 && result.charAt(length - 1) == '\r') {
						result.setLength(length - 1);
					}
					if (result.isEmpty()) {
						throw new IOException("Resurgam assistant readiness is invalid");
					}
					return result.toString();
				}
				if (result.length() >= 16 * 1024) {
					throw new IOException("Resurgam assistant readiness is invalid");
				}
				result.append((char) character);
				continue;
			}
			Thread.sleep(50);
		}
	}

	private static String errorMessage(String body, int status) {
		try {
			JsonObject root = parseObject(body, "assistant error");
			JsonObject error = root.getAsJsonObject("error");
			if (error != null && error.has("message")) {
				String message = text(error, "message");
				return message.length() <= 512 ? message : message.substring(0, 512);
			}
		}
		catch (IOException | RuntimeException ignored) {
			// Use the bounded generic status message below.
		}
		return "Resurgam assistant request failed with status " + status;
	}

	private static JsonObject parseObject(String value, String description) throws IOException {
		try {
			JsonElement parsed = JsonParser.parseString(value);
			if (!parsed.isJsonObject()) {
				throw new IOException(description + " must be an object");
			}
			return parsed.getAsJsonObject();
		}
		catch (RuntimeException exception) {
			throw new IOException(description + " is invalid JSON", exception);
		}
	}

	private static void exactKeys(JsonObject value, Set<String> expected,
			String description) throws IOException {
		if (!new HashSet<>(value.keySet()).equals(expected)) {
			throw new IOException(description + " has invalid fields");
		}
	}

	private static String text(JsonObject value, String key) throws IOException {
		JsonElement selected = value.get(key);
		if (selected == null || !selected.isJsonPrimitive() ||
				!selected.getAsJsonPrimitive().isString()) {
			throw new IOException("assistant field " + key + " must be text");
		}
		String result = selected.getAsString();
		if (result.isBlank() || result.length() > 16_000) {
			throw new IOException("assistant field " + key + " is outside its bound");
		}
		return result;
	}

	private static boolean booleanValue(JsonObject value, String key) throws IOException {
		JsonElement selected = value.get(key);
		if (selected == null || !selected.isJsonPrimitive() ||
				!selected.getAsJsonPrimitive().isBoolean()) {
			throw new IOException("assistant field " + key + " must be boolean");
		}
		return selected.getAsBoolean();
	}

	private static JsonArray array(JsonObject value, String key) throws IOException {
		JsonElement selected = value.get(key);
		if (selected == null || !selected.isJsonArray()) {
			throw new IOException("assistant field " + key + " must be an array");
		}
		return selected.getAsJsonArray();
	}

	private static List<String> stringArray(JsonObject value, String key, int maximum)
			throws IOException {
		JsonArray selected = array(value, key);
		if (selected.size() > maximum) {
			throw new IOException("assistant field " + key + " exceeds its bound");
		}
		List<String> result = new ArrayList<>();
		for (JsonElement item : selected) {
			if (!item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString()) {
				throw new IOException("assistant field " + key + " contains invalid text");
			}
			String rendered = item.getAsString();
			if (rendered.isBlank() || rendered.length() > 1_024) {
				throw new IOException("assistant field " + key + " contains text outside its bound");
			}
			result.add(rendered);
		}
		return List.copyOf(result);
	}

	private static List<String> citations(JsonArray values) throws IOException {
		if (values.size() > 32) {
			throw new IOException("assistant response contains too many citations");
		}
		List<String> result = new ArrayList<>();
		for (JsonElement element : values) {
			if (!element.isJsonObject()) {
				throw new IOException("assistant citation is invalid");
			}
			JsonObject citation = element.getAsJsonObject();
			exactKeys(citation, Set.of("id", "kind", "label", "locator"),
				"assistant citation");
			JsonElement locatorElement = citation.get("locator");
			if (locatorElement == null || !locatorElement.isJsonObject()) {
				throw new IOException("assistant citation locator is invalid");
			}
			JsonObject locator = locatorElement.getAsJsonObject();
			if (locator.size() > 8) {
				throw new IOException("assistant citation locator exceeds its bound");
			}
			for (String key : locator.keySet()) {
				JsonElement item = locator.get(key);
				if (key.isBlank() || key.length() > 64 || item == null ||
						!item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString() ||
						item.getAsString().isBlank() || item.getAsString().length() > 512) {
					throw new IOException("assistant citation locator is invalid");
				}
			}
			result.add(text(citation, "id") + " · " + text(citation, "label"));
		}
		return List.copyOf(result);
	}

	private static String requiredEnvironment(String name) throws IOException {
		String value = System.getenv(name);
		if (value == null || value.isBlank() || value.length() > 4_096) {
			throw new IOException(
				"Open Ghidra through resurgam ghidra open to enable Ask Resurgam");
		}
		return value;
	}

	private static Path absoluteRegularFile(String value, String description)
			throws IOException {
		Path path = Path.of(value);
		if (!path.isAbsolute()) {
			throw new IOException("Resurgam " + description + " is unavailable");
		}
		path = path.normalize();
		if (!Files.isRegularFile(path) || !Files.isExecutable(path)) {
			throw new IOException("Resurgam " + description + " is unavailable");
		}
		return path;
	}

	private static Path absoluteDirectory(String value, String description)
			throws IOException {
		Path path = Path.of(value);
		if (!path.isAbsolute()) {
			throw new IOException("Resurgam " + description + " is unavailable");
		}
		path = path.normalize();
		if (!Files.isDirectory(path)) {
			throw new IOException("Resurgam " + description + " is unavailable");
		}
		return path;
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
	}

	record Status(boolean available, boolean configured, String provider, String model,
			String keyring, List<String> setup, String privacy) {
	}

	record Context(String title, String question, String label, List<String> suggestions,
			int sourceCount) {
	}

	record Answer(String answer, List<String> citations, List<String> followUps, String model) {
	}

	record Message(String role, String content) {
	}
}
