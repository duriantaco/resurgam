/*
 * Licensed under the Apache License, Version 2.0.
 */
package resurgam.ghidra;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import com.google.gson.JsonParser;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.listing.Program;

final class ResultsPayload {

	static final List<TableSpec> TABLES = List.of(
		new TableSpec("findings", "Findings",
			List.of("Severity", "Status", "Title", "Category", "Address")),
		new TableSpec("entities", "Entities",
			List.of("Kind", "Label", "Key", "Address", "Selected analysis")),
		new TableSpec("relationships", "Relationships",
			List.of("Predicate", "Source", "Target", "Address")),
		new TableSpec("evidence", "Evidence",
			List.of("Retrieved", "Mode", "Collector", "Source", "Address")),
		new TableSpec("subjects", "Subjects", List.of("Kind", "Key", "Address")),
		new TableSpec("claims", "Claims",
			List.of("Predicate", "Value", "Basis", "Observed", "Address")),
		new TableSpec("coverage", "Coverage",
			List.of("Capability", "Status", "Finished", "Gaps", "Address")),
		new TableSpec("links", "Provenance links",
			List.of("Link type", "Source", "Target", "Address")));

	private static final String SCHEMA = "resurgam.ghidra-results.v2";
	private static final String GRAPH_SCHEMA = "resurgam.intelligence.case";
	private static final String KNOWLEDGE_SCHEMA = "resurgam.intelligence.knowledge.v1";
	private static final String RESULTS_NAME = ".resurgam-results.json";
	private static final String DIGEST_NAME = ".resurgam-results.sha256";
	private static final long MAX_BYTES = 64L * 1024L * 1024L;
	private static final int MAX_ROWS = 100_000;
	private static final int MAX_DETAIL_CHARACTERS = 512 * 1024;
	private static final Pattern DIGEST = Pattern.compile("[0-9a-f]{64}");
	private static final Pattern ADDRESS = Pattern.compile(
		"(?:[A-Za-z_][A-Za-z0-9_.-]*:)?(?:0x)?[0-9A-Fa-f]+");
	private static final Gson COMPACT = new GsonBuilder().disableHtmlEscaping().create();
	private static final Gson PRETTY = new GsonBuilder().disableHtmlEscaping()
		.setPrettyPrinting().create();

	private final String caseSlug;
	private final String selectedAnalysisId;
	private final String sha256;
	private final Map<String, List<ResultRow>> rows;

	private ResultsPayload(String caseSlug, String selectedAnalysisId, String sha256,
			Map<String, List<ResultRow>> rows) {
		this.caseSlug = caseSlug;
		this.selectedAnalysisId = selectedAnalysisId;
		this.sha256 = sha256;
		Map<String, List<ResultRow>> immutable = new LinkedHashMap<>();
		for (Map.Entry<String, List<ResultRow>> entry : rows.entrySet()) {
			immutable.put(entry.getKey(), List.copyOf(entry.getValue()));
		}
		this.rows = Collections.unmodifiableMap(immutable);
	}

	static ResultsPayload load(Program program) throws IOException {
		SnapshotLocation location = locate(program);
		byte[] payload = readBoundedRegularFile(location.path(), MAX_BYTES, "results snapshot");
		String observedDigest = sha256(payload);
		if (!MessageDigest.isEqual(observedDigest.getBytes(StandardCharsets.US_ASCII),
				location.expectedSha256().getBytes(StandardCharsets.US_ASCII))) {
			throw new IOException("Resurgam results snapshot digest changed");
		}
		String rendered;
		try {
			rendered = StandardCharsets.UTF_8.newDecoder()
				.onMalformedInput(CodingErrorAction.REPORT)
				.onUnmappableCharacter(CodingErrorAction.REPORT)
				.decode(ByteBuffer.wrap(payload)).toString();
		}
		catch (CharacterCodingException exception) {
			throw new IOException("Resurgam results snapshot is not UTF-8", exception);
		}

		JsonObject root;
		try {
			JsonElement parsed = JsonParser.parseString(rendered);
			if (!parsed.isJsonObject()) {
				throw new IOException("Resurgam results snapshot must be an object");
			}
			root = parsed.getAsJsonObject();
		}
		catch (JsonParseException | IllegalStateException exception) {
			throw new IOException("Resurgam results snapshot is invalid JSON", exception);
		}
		requireKeys(root, Set.of("schema_version", "case_slug", "selected_analysis_id",
			"artifact_sha256", "analysis_result_sha256", "summary", "graph_sha256",
			"knowledge_sha256", "graph", "knowledge"), "results snapshot");
		if (!SCHEMA.equals(string(root, "schema_version", "results snapshot"))) {
			throw new IOException("unsupported Resurgam results snapshot schema");
		}
		String caseSlug = nonBlank(string(root, "case_slug", "results snapshot"), "case slug");
		String analysisId = nonBlank(
			string(root, "selected_analysis_id", "results snapshot"), "analysis id");
		String artifactSha256 = digest(
			string(root, "artifact_sha256", "results snapshot"), "artifact digest");
		String programSha256 = program.getExecutableSHA256();
		if (programSha256 == null ||
				!artifactSha256.equals(programSha256.toLowerCase(Locale.ROOT))) {
			throw new IOException(
				"the current Ghidra program is not the artifact bound to these results");
		}
		digest(string(root, "analysis_result_sha256", "results snapshot"),
			"analysis result digest");
		digest(string(root, "graph_sha256", "results snapshot"), "graph digest");
		digest(string(root, "knowledge_sha256", "results snapshot"), "knowledge digest");
		JsonObject summary = object(root, "summary", "results snapshot");
		JsonObject graph = object(root, "graph", "results snapshot");
		JsonObject knowledge = object(root, "knowledge", "results snapshot");
		validateCaseDocuments(caseSlug, summary, graph, knowledge);
		Map<String, List<ResultRow>> rows = new Builder(graph, knowledge, analysisId).build();
		return new ResultsPayload(caseSlug, analysisId, observedDigest, rows);
	}

	private static SnapshotLocation locate(Program program) throws IOException {
		if (program == null || program.getDomainFile() == null ||
				program.getDomainFile().getProjectLocator() == null) {
			throw new IOException("the current program is not stored in a local Ghidra project");
		}
		Path marker = program.getDomainFile().getProjectLocator().getMarkerFile().toPath()
			.toAbsolutePath().normalize();
		Path parent = marker.getParent();
		if (parent == null) {
			throw new IOException("the current Ghidra project has no local parent directory");
		}
		Path expectedPath = parent.resolve(RESULTS_NAME).normalize();
		String environmentPath = System.getenv("RESURGAM_GHIDRA_RESULTS");
		String environmentDigest = System.getenv("RESURGAM_GHIDRA_RESULTS_SHA256");
		if (environmentPath != null && environmentDigest != null) {
			Path candidate;
			try {
				candidate = Path.of(environmentPath).toAbsolutePath().normalize();
			}
			catch (RuntimeException exception) {
				throw new IOException("RESURGAM_GHIDRA_RESULTS is not a valid path", exception);
			}
			if (candidate.equals(expectedPath)) {
				return new SnapshotLocation(expectedPath,
					digest(environmentDigest, "launch snapshot digest"));
			}
		}
		byte[] sidecar = readBoundedRegularFile(parent.resolve(DIGEST_NAME), 128,
			"results digest sidecar");
		String expectedDigest;
		try {
			expectedDigest = StandardCharsets.US_ASCII.newDecoder()
				.onMalformedInput(CodingErrorAction.REPORT)
				.onUnmappableCharacter(CodingErrorAction.REPORT)
				.decode(ByteBuffer.wrap(sidecar)).toString().strip();
		}
		catch (CharacterCodingException exception) {
			throw new IOException("Resurgam results digest sidecar is not ASCII", exception);
		}
		return new SnapshotLocation(expectedPath, digest(expectedDigest, "snapshot digest"));
	}

	static Address resolveAddress(Program program, String rawAddress) {
		if (program == null || rawAddress == null) {
			return null;
		}
		String selected = addressCandidate(rawAddress);
		if (selected == null) {
			return null;
		}
		AddressFactory factory = program.getAddressFactory();
		LinkedHashSet<String> candidates = new LinkedHashSet<>();
		candidates.add(selected);
		candidates.add(selected.replace(":0x", ":"));
		if (selected.startsWith("0x")) {
			candidates.add(selected.substring(2));
		}
		Address fallback = null;
		for (String candidate : candidates) {
			try {
				Address direct = factory.getAddress(candidate);
				if (direct != null) {
					if (program.getMemory().contains(direct)) {
						return direct;
					}
					fallback = fallback == null ? direct : fallback;
				}
				for (Address address : factory.getAllAddresses(candidate)) {
					if (program.getMemory().contains(address)) {
						return address;
					}
					fallback = fallback == null ? address : fallback;
				}
			}
			catch (RuntimeException ignored) {
				// Try the next syntax accepted by Ghidra's address factory.
			}
		}
		return fallback;
	}

	String caseSlug() {
		return caseSlug;
	}

	String shortAnalysisId() {
		return selectedAnalysisId.length() <= 24 ? selectedAnalysisId
				: selectedAnalysisId.substring(0, 24) + "...";
	}

	String sha256() {
		return sha256;
	}

	List<ResultRow> rows(String key) {
		return rows.getOrDefault(key, List.of());
	}

	int totalRows() {
		return rows.values().stream().mapToInt(List::size).sum();
	}

	private static void validateCaseDocuments(String caseSlug, JsonObject summary,
			JsonObject graph, JsonObject knowledge) throws IOException {
		if (!caseSlug.equals(string(summary, "case_slug", "case summary"))) {
			throw new IOException("Resurgam case summary identifies a different case");
		}
		requireKeys(graph, Set.of("schema", "case", "entities", "relationships",
			"observations", "findings", "evidence_links"), "case graph");
		JsonObject graphSchema = object(graph, "schema", "case graph");
		requireKeys(graphSchema, Set.of("name", "version"), "case graph schema");
		if (!GRAPH_SCHEMA.equals(string(graphSchema, "name", "case graph schema")) ||
				integer(graphSchema, "version", "case graph schema") != 1) {
			throw new IOException("unsupported Resurgam case graph schema");
		}
		validateCaseIdentity(caseSlug, object(graph, "case", "case graph"), "case graph");
		array(graph, "entities", "case graph");
		array(graph, "relationships", "case graph");
		array(graph, "observations", "case graph");
		array(graph, "findings", "case graph");
		JsonObject evidenceLinks = object(graph, "evidence_links", "case graph");
		requireKeys(evidenceLinks, Set.of("entities", "relationships"),
			"graph evidence links");

		requireKeys(knowledge, Set.of("schema_version", "case", "subjects", "claims",
			"coverage", "links"), "knowledge graph");
		if (!KNOWLEDGE_SCHEMA.equals(
				string(knowledge, "schema_version", "knowledge graph"))) {
			throw new IOException("unsupported Resurgam knowledge graph schema");
		}
		validateCaseIdentity(caseSlug, object(knowledge, "case", "knowledge graph"),
			"knowledge graph");
		array(knowledge, "subjects", "knowledge graph");
		array(knowledge, "claims", "knowledge graph");
		array(knowledge, "coverage", "knowledge graph");
		JsonObject knowledgeLinks = object(knowledge, "links", "knowledge graph");
		requireKeys(knowledgeLinks,
			Set.of("subject_entities", "claim_evidence", "coverage_evidence"),
			"knowledge links");
	}

	private static void validateCaseIdentity(String caseSlug, JsonObject identity,
			String description) throws IOException {
		requireKeys(identity, Set.of("slug"), description + " identity");
		if (!caseSlug.equals(string(identity, "slug", description + " identity"))) {
			throw new IOException("Resurgam " + description + " identifies a different case");
		}
	}

	record TableSpec(String key, String title, List<String> columns) {
		TableSpec {
			columns = List.copyOf(columns);
		}
	}

	private record SnapshotLocation(Path path, String expectedSha256) {
	}

	private static final class Builder {

		private final JsonObject graph;
		private final JsonObject knowledge;
		private final String selectedAnalysisId;
		private final Map<String, JsonObject> entities = new LinkedHashMap<>();
		private final Map<String, String> entityLabels = new LinkedHashMap<>();
		private final Map<String, String> entityAddresses = new LinkedHashMap<>();
		private final Map<String, String> relationshipAddresses = new LinkedHashMap<>();
		private final Map<String, String> findingAddresses = new LinkedHashMap<>();
		private final Map<String, String> claimAddresses = new LinkedHashMap<>();
		private final Map<String, String> coverageAddresses = new LinkedHashMap<>();
		private final Map<String, LinkedHashSet<String>> evidenceAddresses =
			new LinkedHashMap<>();
		private final Map<String, LinkedHashSet<String>> subjectAddresses =
			new LinkedHashMap<>();
		private final Map<String, List<ResultRow>> rows = new LinkedHashMap<>();

		Builder(JsonObject graph, JsonObject knowledge, String selectedAnalysisId) {
			this.graph = graph;
			this.knowledge = knowledge;
			this.selectedAnalysisId = selectedAnalysisId;
			for (TableSpec spec : TABLES) {
				rows.put(spec.key(), new ArrayList<>());
			}
		}

		Map<String, List<ResultRow>> build() throws IOException {
			indexEntities();
			JsonObject selectedAnalysis = entities.get(selectedAnalysisId);
			if (selectedAnalysis == null ||
					!"analysis".equals(string(selectedAnalysis, "kind", "selected analysis"))) {
				throw new IOException("selected Resurgam analysis is absent from the case graph");
			}
			indexSubjectEntities();
			addEntityRows();
			addRelationshipRows();
			addFindingRows();
			addSubjectRows();
			addClaimRows();
			addCoverageRows();
			addEvidenceLinkRows();
			addKnowledgeLinkRows();
			addObservationRows();
			int total = rows.values().stream().mapToInt(List::size).sum();
			if (total > MAX_ROWS) {
				throw new IOException("Resurgam snapshot exceeds the native table row bound");
			}
			return rows;
		}

		private void indexEntities() throws IOException {
			for (JsonElement element : array(graph, "entities", "case graph")) {
				JsonObject entity = asObject(element, "entity");
				String id = nonBlank(string(entity, "id", "entity"), "entity id");
				if (entities.put(id, entity) != null) {
					throw new IOException("duplicate entity in Resurgam snapshot: " + id);
				}
				String label = nonBlank(string(entity, "label", "entity"), "entity label");
				entityLabels.put(id, label);
				String address = entityAddress(entity);
				if (address != null) {
					entityAddresses.put(id, address);
				}
			}
		}

		private void indexSubjectEntities() throws IOException {
			JsonObject links = object(knowledge, "links", "knowledge graph");
			for (JsonElement element : array(links, "subject_entities", "knowledge links")) {
				JsonObject link = asObject(element, "subject/entity link");
				String subjectId = string(link, "subject_id", "subject/entity link");
				String entityId = string(link, "entity_id", "subject/entity link");
				addAddress(subjectAddresses, subjectId, entityAddresses.get(entityId));
			}
		}

		private void addEntityRows() throws IOException {
			for (Map.Entry<String, JsonObject> entry : entities.entrySet()) {
				JsonObject entity = entry.getValue();
				String id = entry.getKey();
				addRow("entities", entityAddresses.get(id), entity,
					string(entity, "kind", "entity"), entityLabels.get(id),
					string(entity, "key", "entity"), displayAddress(entityAddresses.get(id)),
					id.equals(selectedAnalysisId) ? "yes" : "");
			}
		}

		private void addRelationshipRows() throws IOException {
			for (JsonElement element : array(graph, "relationships", "case graph")) {
				JsonObject relationship = asObject(element, "relationship");
				String id = string(relationship, "id", "relationship");
				String sourceId = string(relationship, "source_id", "relationship");
				String targetId = string(relationship, "target_id", "relationship");
				String address = first(entityAddresses.get(sourceId), entityAddresses.get(targetId));
				relationshipAddresses.put(id, address);
				addRow("relationships", address, relationship,
					string(relationship, "predicate", "relationship"),
					entityLabel(sourceId), entityLabel(targetId), displayAddress(address));
			}
		}

		private void addFindingRows() throws IOException {
			for (JsonElement element : array(graph, "findings", "case graph")) {
				JsonObject finding = asObject(element, "finding");
				String id = string(finding, "id", "finding");
				String address = firstEntityAddress(array(finding, "entity_ids", "finding"));
				findingAddresses.put(id, address);
				addRow("findings", address, finding,
					string(finding, "severity", "finding"),
					string(finding, "status", "finding"),
					string(finding, "title", "finding"),
					string(finding, "category", "finding"), displayAddress(address));

				for (JsonElement entityId : array(finding, "entity_ids", "finding")) {
					String targetId = scalarString(entityId, "finding entity id");
					addSyntheticLink("finding/entity", id, entityLabel(targetId), address,
						"finding_id", id, "entity_id", targetId);
				}
				for (JsonElement evidenceId : array(finding, "evidence_ids", "finding")) {
					String targetId = scalarString(evidenceId, "finding evidence id");
					addAddress(evidenceAddresses, targetId, address);
					addSyntheticLink("finding/evidence", id, targetId, address,
						"finding_id", id, "evidence_id", targetId);
				}
			}
		}

		private void addSubjectRows() throws IOException {
			for (JsonElement element : array(knowledge, "subjects", "knowledge graph")) {
				JsonObject subject = asObject(element, "subject");
				String id = string(subject, "id", "subject");
				String address = first(subjectAddresses.get(id));
				addRow("subjects", address, subject, string(subject, "kind", "subject"),
					string(subject, "key", "subject"), displayAddress(address));
			}
		}

		private void addClaimRows() throws IOException {
			for (JsonElement element : array(knowledge, "claims", "knowledge graph")) {
				JsonObject claim = asObject(element, "claim");
				String id = string(claim, "id", "claim");
				String sourceEntity = optionalString(claim, "source_entity_id");
				String subjectId = string(claim, "subject_id", "claim");
				String address = first(entityAddresses.get(sourceEntity),
					first(subjectAddresses.get(subjectId)));
				claimAddresses.put(id, address);
				addRow("claims", address, claim, string(claim, "predicate", "claim"),
					compact(claim.get("value")), string(claim, "basis", "claim"),
					string(claim, "observed_at", "claim"), displayAddress(address));
				for (JsonElement evidenceId : array(claim, "evidence_ids", "claim")) {
					addAddress(evidenceAddresses,
						scalarString(evidenceId, "claim evidence id"), address);
				}
			}
		}

		private void addCoverageRows() throws IOException {
			for (JsonElement element : array(knowledge, "coverage", "knowledge graph")) {
				JsonObject coverage = asObject(element, "coverage");
				String id = string(coverage, "id", "coverage");
				String subjectId = string(coverage, "subject_id", "coverage");
				String address = first(subjectAddresses.get(subjectId));
				coverageAddresses.put(id, address);
				addRow("coverage", address, coverage,
					string(coverage, "capability", "coverage"),
					string(coverage, "status", "coverage"),
					string(coverage, "finished_at", "coverage"),
					compact(coverage.get("gaps")), displayAddress(address));
				for (JsonElement evidenceId : array(coverage, "evidence_ids", "coverage")) {
					addAddress(evidenceAddresses,
						scalarString(evidenceId, "coverage evidence id"), address);
				}
			}
		}

		private void addEvidenceLinkRows() throws IOException {
			JsonObject links = object(graph, "evidence_links", "case graph");
			for (JsonElement element : array(links, "entities", "graph evidence links")) {
				JsonObject link = asObject(element, "entity/evidence link");
				String entityId = string(link, "entity_id", "entity/evidence link");
				String evidenceId = string(link, "evidence_id", "entity/evidence link");
				String address = entityAddresses.get(entityId);
				addAddress(evidenceAddresses, evidenceId, address);
				addRow("links", address, link, "entity/evidence", entityLabel(entityId),
					evidenceId, displayAddress(address));
			}
			for (JsonElement element : array(links, "relationships", "graph evidence links")) {
				JsonObject link = asObject(element, "relationship/evidence link");
				String relationshipId = string(link, "relationship_id",
					"relationship/evidence link");
				String evidenceId = string(link, "evidence_id", "relationship/evidence link");
				String address = relationshipAddresses.get(relationshipId);
				addAddress(evidenceAddresses, evidenceId, address);
				addRow("links", address, link, "relationship/evidence", relationshipId,
					evidenceId, displayAddress(address));
			}
		}

		private void addKnowledgeLinkRows() throws IOException {
			JsonObject links = object(knowledge, "links", "knowledge graph");
			for (JsonElement element : array(links, "subject_entities", "knowledge links")) {
				JsonObject link = asObject(element, "subject/entity link");
				String subjectId = string(link, "subject_id", "subject/entity link");
				String entityId = string(link, "entity_id", "subject/entity link");
				String address = entityAddresses.get(entityId);
				addRow("links", address, link, "subject/entity", subjectId,
					entityLabel(entityId), displayAddress(address));
			}
			addEvidenceKnowledgeLinks(links, "claim_evidence", "claim_id",
				"claim/evidence", claimAddresses);
			addEvidenceKnowledgeLinks(links, "coverage_evidence", "coverage_id",
				"coverage/evidence", coverageAddresses);
		}

		private void addEvidenceKnowledgeLinks(JsonObject links, String arrayName,
				String sourceField, String type, Map<String, String> addresses) throws IOException {
			for (JsonElement element : array(links, arrayName, "knowledge links")) {
				JsonObject link = asObject(element, type + " link");
				String sourceId = string(link, sourceField, type + " link");
				String evidenceId = string(link, "evidence_id", type + " link");
				String address = addresses.get(sourceId);
				addAddress(evidenceAddresses, evidenceId, address);
				addRow("links", address, link, type, sourceId, evidenceId,
					displayAddress(address));
			}
		}

		private void addObservationRows() throws IOException {
			for (JsonElement element : array(graph, "observations", "case graph")) {
				JsonObject observation = asObject(element, "observation");
				String id = string(observation, "id", "observation");
				String address = first(evidenceAddresses.get(id));
				addRow("evidence", address, observation,
					string(observation, "retrieved_at", "observation"),
					string(observation, "mode", "observation"),
					string(observation, "collector", "observation"),
					string(observation, "source_uri", "observation"),
					displayAddress(address));
			}
		}

		private String entityAddress(JsonObject entity) throws IOException {
			String kind = string(entity, "kind", "entity");
			if (!kind.startsWith("native-")) {
				return null;
			}
			JsonObject properties = object(entity, "properties", "entity");
			String coordinate = optionalString(properties, "coordinate");
			String candidate = addressCandidate(coordinate);
			if (candidate != null) {
				return candidate;
			}
			JsonElement recordsElement = properties.get("records");
			if (recordsElement == null || !recordsElement.isJsonArray()) {
				return null;
			}
			for (JsonElement element : recordsElement.getAsJsonArray()) {
				if (!element.isJsonObject()) {
					continue;
				}
				JsonObject record = element.getAsJsonObject();
				if (!"ghidra".equals(optionalString(record, "source")) &&
						!"ghidra-callgraph".equals(optionalString(record, "source"))) {
					continue;
				}
				for (String field : List.of("entry", "address", "start", "function_entry")) {
					candidate = addressCandidate(optionalString(record, field));
					if (candidate != null) {
						return candidate;
					}
				}
			}
			return null;
		}

		private String firstEntityAddress(JsonArray identifiers) throws IOException {
			List<String> addresses = new ArrayList<>();
			for (JsonElement identifier : identifiers) {
				String address = entityAddresses.get(scalarString(identifier, "entity id"));
				if (address != null) {
					addresses.add(address);
				}
			}
			addresses.sort(Comparator.naturalOrder());
			return addresses.isEmpty() ? null : addresses.get(0);
		}

		private String entityLabel(String identifier) {
			String label = entityLabels.get(identifier);
			return label == null ? identifier : label;
		}

		private void addSyntheticLink(String type, String source, String target,
				String address, String firstKey, String firstValue, String secondKey,
				String secondValue) throws IOException {
			JsonObject link = new JsonObject();
			link.addProperty(firstKey, firstValue);
			link.addProperty(secondKey, secondValue);
			addRow("links", address, link, type, source, target, displayAddress(address));
		}

		private void addRow(String table, String address, JsonObject detail,
				String... cells) throws IOException {
			List<ResultRow> target = rows.get(table);
			if (target == null) {
				throw new IOException("unknown Resurgam result table: " + table);
			}
			if (target.size() >= MAX_ROWS) {
				throw new IOException("Resurgam result table exceeds its row bound: " + table);
			}
			target.add(new ResultRow(List.of(cells), address, detail(detail)));
		}
	}

	private static byte[] readBoundedRegularFile(Path path, long maximum, String description)
			throws IOException {
		BasicFileAttributes before = Files.readAttributes(path, BasicFileAttributes.class,
			LinkOption.NOFOLLOW_LINKS);
		if (Files.isSymbolicLink(path) || !before.isRegularFile()) {
			throw new IOException("Resurgam " + description + " must be a regular file");
		}
		if (before.size() < 1 || before.size() > maximum) {
			throw new IOException("Resurgam " + description + " exceeds its byte bound");
		}
		byte[] result = Files.readAllBytes(path);
		BasicFileAttributes after = Files.readAttributes(path, BasicFileAttributes.class,
			LinkOption.NOFOLLOW_LINKS);
		if (!sameFile(before, after) || result.length != before.size()) {
			throw new IOException("Resurgam " + description + " changed while it was read");
		}
		return result;
	}

	private static boolean sameFile(BasicFileAttributes left, BasicFileAttributes right) {
		Object leftKey = left.fileKey();
		Object rightKey = right.fileKey();
		return left.isRegularFile() && right.isRegularFile() && left.size() == right.size() &&
			left.lastModifiedTime().equals(right.lastModifiedTime()) &&
			(leftKey == null || rightKey == null || leftKey.equals(rightKey));
	}

	private static String sha256(byte[] payload) throws IOException {
		try {
			return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload));
		}
		catch (NoSuchAlgorithmException exception) {
			throw new IOException("SHA-256 is unavailable", exception);
		}
	}

	private static String digest(String value, String description) throws IOException {
		if (value == null || !DIGEST.matcher(value).matches()) {
			throw new IOException("Resurgam " + description + " is not a SHA-256 digest");
		}
		return value;
	}

	private static void requireKeys(JsonObject object, Set<String> expected, String description)
			throws IOException {
		if (!object.keySet().equals(expected)) {
			throw new IOException("Resurgam " + description + " has unexpected fields");
		}
	}

	private static JsonObject object(JsonObject owner, String key, String description)
			throws IOException {
		JsonElement value = owner.get(key);
		if (value == null || !value.isJsonObject()) {
			throw new IOException("Resurgam " + description + " field " + key +
				" must be an object");
		}
		return value.getAsJsonObject();
	}

	private static JsonArray array(JsonObject owner, String key, String description)
			throws IOException {
		JsonElement value = owner.get(key);
		if (value == null || !value.isJsonArray()) {
			throw new IOException("Resurgam " + description + " field " + key +
				" must be an array");
		}
		return value.getAsJsonArray();
	}

	private static JsonObject asObject(JsonElement value, String description) throws IOException {
		if (value == null || !value.isJsonObject()) {
			throw new IOException("Resurgam " + description + " must be an object");
		}
		return value.getAsJsonObject();
	}

	private static String string(JsonObject owner, String key, String description)
			throws IOException {
		JsonElement value = owner.get(key);
		if (value == null || !value.isJsonPrimitive() ||
				!value.getAsJsonPrimitive().isString()) {
			throw new IOException("Resurgam " + description + " field " + key +
				" must be text");
		}
		return value.getAsString();
	}

	private static int integer(JsonObject owner, String key, String description)
			throws IOException {
		JsonElement value = owner.get(key);
		if (value == null || !value.isJsonPrimitive() ||
				!value.getAsJsonPrimitive().isNumber()) {
			throw new IOException("Resurgam " + description + " field " + key +
				" must be an integer");
		}
		try {
			int selected = value.getAsInt();
			if (!Integer.toString(selected).equals(value.getAsString())) {
				throw new NumberFormatException("non-canonical integer");
			}
			return selected;
		}
		catch (NumberFormatException exception) {
			throw new IOException("Resurgam " + description + " field " + key +
				" must be an integer", exception);
		}
	}

	private static String optionalString(JsonObject owner, String key) {
		JsonElement value = owner.get(key);
		if (value == null || value.isJsonNull() || !value.isJsonPrimitive() ||
				!value.getAsJsonPrimitive().isString()) {
			return null;
		}
		return value.getAsString();
	}

	private static String scalarString(JsonElement value, String description) throws IOException {
		if (value == null || !value.isJsonPrimitive() ||
				!value.getAsJsonPrimitive().isString()) {
			throw new IOException("Resurgam " + description + " must be text");
		}
		return value.getAsString();
	}

	private static String nonBlank(String value, String description) throws IOException {
		if (value == null || value.isBlank()) {
			throw new IOException("Resurgam " + description + " cannot be blank");
		}
		return value;
	}

	private static String addressCandidate(String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String selected = value.strip();
		while (selected.startsWith("virtual-address:")) {
			selected = selected.substring("virtual-address:".length());
		}
		if (selected.startsWith("file-offset:") || !ADDRESS.matcher(selected).matches()) {
			return null;
		}
		return selected;
	}

	private static String displayAddress(String value) {
		return value == null ? "" : value;
	}

	private static String first(String... values) {
		for (String value : values) {
			if (value != null) {
				return value;
			}
		}
		return null;
	}

	private static String first(Set<String> values) {
		if (values == null || values.isEmpty()) {
			return null;
		}
		return values.stream().sorted().findFirst().orElse(null);
	}

	private static void addAddress(Map<String, LinkedHashSet<String>> target,
			String identifier, String address) {
		if (identifier != null && address != null) {
			target.computeIfAbsent(identifier, ignored -> new LinkedHashSet<>()).add(address);
		}
	}

	private static String compact(JsonElement value) {
		if (value == null || value.isJsonNull()) {
			return "null";
		}
		String rendered = value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
				? value.getAsString() : COMPACT.toJson(value);
		return rendered.length() <= 180 ? rendered : rendered.substring(0, 177) + "...";
	}

	private static String detail(JsonObject value) {
		String rendered = PRETTY.toJson(value);
		if (rendered.length() <= MAX_DETAIL_CHARACTERS) {
			return rendered;
		}
		return rendered.substring(0, MAX_DETAIL_CHARACTERS) +
			"\n\n[Detail truncated in the panel; the verified snapshot retains the full record.]";
	}
}
