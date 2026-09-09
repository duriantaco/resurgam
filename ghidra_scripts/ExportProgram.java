// Export stable, machine-readable analysis artifacts for Resurgam.
//
// Run through analyzeHeadless with:
//   -postScript ExportProgram.java <output-directory> <program-archive> <max-program-bytes>

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.DecompiledFunction;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.block.BasicBlockModel;
import ghidra.program.model.block.CodeBlock;
import ghidra.program.model.block.CodeBlockIterator;
import ghidra.program.model.block.CodeBlockReference;
import ghidra.program.model.block.CodeBlockReferenceIterator;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;


public class ExportProgram extends GhidraScript {
    private static final int SCHEMA_VERSION = 1;
    private static final String GENERATOR = "resurgam.ghidra";
    private static final int DECOMPILE_TIMEOUT_SECONDS = 30;

    @Override
    protected void run() throws Exception {
        String[] arguments = getScriptArgs();
        if (
            arguments.length != 3 ||
            arguments[0].trim().isEmpty() ||
            arguments[1].trim().isEmpty() ||
            arguments[2].trim().isEmpty()
        ) {
            throw new IllegalArgumentException(
                "ExportProgram.java requires output-directory, program-archive, and max-program-bytes arguments"
            );
        }
        if (currentProgram == null) {
            throw new IllegalStateException("ExportProgram.java has no current program");
        }

        Path output = Path.of(arguments[0]).toAbsolutePath().normalize();
        Path programArchive = Path.of(arguments[1]).toAbsolutePath().normalize();
        long maxProgramBytes;
        try {
            maxProgramBytes = Long.parseLong(arguments[2]);
        }
        catch (NumberFormatException exception) {
            throw new IllegalArgumentException("max-program-bytes must be an integer");
        }
        if (maxProgramBytes < 1) {
            throw new IllegalArgumentException("max-program-bytes must be positive");
        }
        Path cfgDirectory = output.resolve("cfg");
        Path decompiledDirectory = output.resolve("decompiled");
        Path disassemblyDirectory = output.resolve("disassembly");
        Path pcodeDirectory = output.resolve("pcode");
        Files.createDirectories(cfgDirectory);
        Files.createDirectories(decompiledDirectory);
        Files.createDirectories(disassemblyDirectory);
        Files.createDirectories(pcodeDirectory);

        List<Function> functions = collectFunctions();
        writeJson(output.resolve("binary.json"), binaryDocument());
        writeJson(output.resolve("functions.json"), functionsDocument(functions));
        writeJson(output.resolve("imports.json"), importsDocument());
        writeJson(output.resolve("strings.json"), stringsDocument());
        writeJson(output.resolve("callgraph.json"), callGraphDocument(functions));
        exportCfg(functions, cfgDirectory);
        exportDecompiled(functions, decompiledDirectory);
        exportDisassembly(functions, disassemblyDirectory);
        exportPcode(functions, pcodeDirectory);
        // GhidraScript opens a transaction around run(). Packed-program export
        // requires an unlocked domain object, so commit this read-only script's
        // transaction before invoking the native GZF writer. The framework's
        // final end(true) call becomes a no-op after this explicit end.
        end(true);
        exportProgramArchive(programArchive, maxProgramBytes);
        println(
            "Resurgam exported " + functions.size() +
            " functions to " + output +
            " and a native Ghidra program archive to " + programArchive
        );
    }

    private void exportProgramArchive(Path destination, long maxProgramBytes)
            throws Exception {
        Files.deleteIfExists(destination);
        currentProgram.saveToPackedFile(destination.toFile(), monitor);
        if (!Files.isRegularFile(destination, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Ghidra did not create a regular program archive");
        }
        long size = Files.size(destination);
        if (size < 1 || size > maxProgramBytes) {
            Files.deleteIfExists(destination);
            throw new IOException("Ghidra program archive exceeded its byte bound");
        }
    }

    private List<Function> collectFunctions() {
        List<Function> functions = new ArrayList<>();
        FunctionIterator iterator =
            currentProgram.getFunctionManager().getFunctions(true);
        while (iterator.hasNext()) {
            Function function = iterator.next();
            if (!function.isExternal()) {
                functions.add(function);
            }
        }
        functions.sort(
            Comparator.comparing(
                (Function function) -> addressString(function.getEntryPoint())
            )
        );
        return functions;
    }

    private Map<String, Object> document() {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("schema_version", SCHEMA_VERSION);
        result.put("generator", GENERATOR);
        result.put("status", "complete");
        return result;
    }

    private Map<String, Object> binaryDocument() {
        Map<String, Object> result = document();
        result.put("name", currentProgram.getName());
        // Do not export the analyser host's import path.  Case provenance
        // identifies the exact input by SHA-256, while host paths are volatile
        // and may disclose an operator's workspace.
        result.put("format", currentProgram.getExecutableFormat());
        result.put("md5", currentProgram.getExecutableMD5());
        String executableSha256 = currentProgram.getExecutableSHA256();
        result.put(
            "sha256",
            executableSha256 == null
                ? null
                : executableSha256.toLowerCase(Locale.ROOT)
        );
        result.put("language_id", currentProgram.getLanguageID().toString());
        result.put(
            "processor",
            currentProgram.getLanguage().getProcessor().toString()
        );
        result.put(
            "byte_order",
            currentProgram.getLanguage().isBigEndian() ? "big" : "little"
        );
        result.put(
            "pointer_size",
            currentProgram.getDefaultPointerSize()
        );
        result.put(
            "compiler_spec",
            currentProgram.getCompilerSpec().getCompilerSpecID().toString()
        );
        result.put("image_base", addressString(currentProgram.getImageBase()));
        result.put("min_address", addressString(currentProgram.getMinAddress()));
        result.put("max_address", addressString(currentProgram.getMaxAddress()));
        return result;
    }

    private Map<String, Object> functionsDocument(List<Function> functions)
            throws Exception {
        List<Object> entries = new ArrayList<>();
        for (Function function : functions) {
            monitor.checkCancelled();
            Map<String, Object> entry = functionIdentity(function);
            entry.put("namespace", function.getParentNamespace().getName());
            entry.put("signature", function.getPrototypeString(true, true));
            entry.put("calling_convention", function.getCallingConventionName());
            entry.put("return_type", function.getReturnType().getDisplayName());
            entry.put("body_address_count", function.getBody().getNumAddresses());
            entry.put("is_thunk", function.isThunk());
            entry.put("has_varargs", function.hasVarArgs());
            entry.put("has_no_return", function.hasNoReturn());
            List<Object> parameters = new ArrayList<>();
            for (Parameter parameter : function.getParameters()) {
                Map<String, Object> parameterEntry = new LinkedHashMap<>();
                parameterEntry.put("ordinal", parameter.getOrdinal());
                parameterEntry.put("name", parameter.getName());
                parameterEntry.put(
                    "data_type",
                    parameter.getDataType().getDisplayName()
                );
                parameterEntry.put(
                    "storage",
                    parameter.getVariableStorage().toString()
                );
                parameters.add(parameterEntry);
            }
            entry.put("parameters", parameters);
            entries.add(entry);
        }
        Map<String, Object> result = document();
        result.put("functions", entries);
        return result;
    }

    private Map<String, Object> importsDocument() throws Exception {
        List<Map<String, Object>> imports = new ArrayList<>();
        SymbolIterator iterator =
            currentProgram.getSymbolTable().getExternalSymbols();
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            Symbol symbol = iterator.next();
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("name", symbol.getName());
            entry.put("qualified_name", symbol.getName(true));
            entry.put("library", symbol.getParentNamespace().getName());
            entry.put("symbol_type", symbol.getSymbolType().toString());
            entry.put("address", addressString(symbol.getAddress()));
            imports.add(entry);
        }
        imports.sort(
            Comparator
                .comparing((Map<String, Object> item) -> stringValue(item.get("library")))
                .thenComparing(item -> stringValue(item.get("qualified_name")))
                .thenComparing(item -> stringValue(item.get("address")))
        );
        Map<String, Object> result = document();
        result.put("imports", new ArrayList<Object>(imports));
        return result;
    }

    private Map<String, Object> stringsDocument() throws Exception {
        List<Map<String, Object>> strings = new ArrayList<>();
        DataIterator iterator =
            currentProgram.getListing().getDefinedData(true);
        while (iterator.hasNext()) {
            monitor.checkCancelled();
            Data data = iterator.next();
            if (!data.hasStringValue()) {
                continue;
            }
            Object value = data.getValue();
            if (!(value instanceof String)) {
                continue;
            }
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("address", addressString(data.getAddress()));
            entry.put("value", value);
            entry.put("length", data.getLength());
            entry.put("data_type", data.getDataType().getDisplayName());
            strings.add(entry);
        }
        strings.sort(
            Comparator
                .comparing((Map<String, Object> item) -> stringValue(item.get("address")))
                .thenComparing(item -> stringValue(item.get("value")))
        );
        Map<String, Object> result = document();
        result.put("strings", new ArrayList<Object>(strings));
        return result;
    }

    private Map<String, Object> callGraphDocument(List<Function> functions)
            throws Exception {
        List<Map<String, Object>> edges = new ArrayList<>();
        Set<String> seen = new TreeSet<>();
        for (Function source : functions) {
            monitor.checkCancelled();
            List<Function> called =
                new ArrayList<>(source.getCalledFunctions(monitor));
            called.sort(
                Comparator.comparing(
                    (Function function) ->
                        addressString(function.getEntryPoint())
                )
            );
            for (Function target : called) {
                String sourceId = functionId(source);
                String targetId = functionId(target);
                String edgeKey = sourceId + "\u0000" + targetId;
                if (!seen.add(edgeKey)) {
                    continue;
                }
                Map<String, Object> edge = new LinkedHashMap<>();
                edge.put("source", sourceId);
                edge.put("source_entry", addressString(source.getEntryPoint()));
                edge.put("target", targetId);
                edge.put("target_entry", addressString(target.getEntryPoint()));
                edge.put("target_name", target.getName());
                edge.put("target_external", target.isExternal());
                edges.add(edge);
            }
        }
        edges.sort(
            Comparator
                .comparing((Map<String, Object> item) -> stringValue(item.get("source")))
                .thenComparing(item -> stringValue(item.get("target")))
        );
        Map<String, Object> result = document();
        result.put("edges", new ArrayList<Object>(edges));
        return result;
    }

    private void exportCfg(List<Function> functions, Path directory)
            throws Exception {
        BasicBlockModel model = new BasicBlockModel(currentProgram);
        List<Object> index = new ArrayList<>();
        for (Function function : functions) {
            monitor.checkCancelled();
            List<Map<String, Object>> blocks = new ArrayList<>();
            CodeBlockIterator blockIterator =
                model.getCodeBlocksContaining(function.getBody(), monitor);
            while (blockIterator.hasNext()) {
                CodeBlock block = blockIterator.next();
                Map<String, Object> blockEntry = new LinkedHashMap<>();
                blockEntry.put("name", block.getName());
                blockEntry.put(
                    "start",
                    addressString(block.getFirstStartAddress())
                );
                blockEntry.put("end", addressString(block.getMaxAddress()));
                blockEntry.put("address_count", block.getNumAddresses());
                blockEntry.put("flow_type", block.getFlowType().toString());
                List<Map<String, Object>> destinations = new ArrayList<>();
                Set<String> seenDestinations = new TreeSet<>();
                CodeBlockReferenceIterator references =
                    block.getDestinations(monitor);
                while (references.hasNext()) {
                    CodeBlockReference reference = references.next();
                    String destinationAddress =
                        addressString(reference.getDestinationAddress());
                    String referentAddress =
                        addressString(reference.getReferent());
                    String destinationFlow = reference.getFlowType().toString();
                    String destinationKey =
                        destinationAddress + "\u0000" +
                        destinationFlow + "\u0000" + referentAddress;
                    if (!seenDestinations.add(destinationKey)) {
                        continue;
                    }
                    Map<String, Object> destination = new LinkedHashMap<>();
                    destination.put("address", destinationAddress);
                    destination.put("referent", referentAddress);
                    destination.put("flow_type", destinationFlow);
                    destinations.add(destination);
                }
                destinations.sort(
                    Comparator
                        .comparing((Map<String, Object> item) -> stringValue(item.get("address")))
                        .thenComparing(item -> stringValue(item.get("flow_type")))
                        .thenComparing(item -> stringValue(item.get("referent")))
                );
                blockEntry.put(
                    "destinations",
                    new ArrayList<Object>(destinations)
                );
                blocks.add(blockEntry);
            }
            blocks.sort(
                Comparator.comparing(
                    (Map<String, Object> item) ->
                        stringValue(item.get("start"))
                )
            );
            String fileName = functionId(function) + ".json";
            Map<String, Object> artifact = document();
            artifact.putAll(functionIdentity(function));
            artifact.put("blocks", new ArrayList<Object>(blocks));
            writeJson(directory.resolve(fileName), artifact);

            Map<String, Object> indexEntry = functionIdentity(function);
            indexEntry.put("file", fileName);
            indexEntry.put("block_count", blocks.size());
            index.add(indexEntry);
        }
        Map<String, Object> indexDocument = document();
        indexDocument.put("functions", index);
        writeJson(directory.resolve("index.json"), indexDocument);
    }

    private void exportDecompiled(
            List<Function> functions,
            Path directory
    ) throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        boolean opened = decompiler.openProgram(currentProgram);
        List<Object> index = new ArrayList<>();
        try {
            for (Function function : functions) {
                monitor.checkCancelled();
                String decompileStatus = "failed";
                String code = null;
                String signature = null;
                if (opened) {
                    DecompileResults results = decompiler.decompileFunction(
                        function,
                        DECOMPILE_TIMEOUT_SECONDS,
                        monitor
                    );
                    if (results.decompileCompleted()) {
                        DecompiledFunction decompiled =
                            results.getDecompiledFunction();
                        if (decompiled != null) {
                            decompileStatus = "complete";
                            code = decompiled.getC();
                            signature = decompiled.getSignature();
                        }
                    }
                    else if (results.isTimedOut()) {
                        decompileStatus = "timed_out";
                    }
                    else if (results.isCancelled()) {
                        decompileStatus = "cancelled";
                    }
                }
                String fileName = functionId(function) + ".json";
                Map<String, Object> artifact = document();
                artifact.putAll(functionIdentity(function));
                artifact.put("decompile_status", decompileStatus);
                artifact.put("signature", signature);
                artifact.put("code", code);
                writeJson(directory.resolve(fileName), artifact);

                Map<String, Object> indexEntry = functionIdentity(function);
                indexEntry.put("file", fileName);
                indexEntry.put("decompile_status", decompileStatus);
                index.add(indexEntry);
            }
        }
        finally {
            decompiler.dispose();
        }
        Map<String, Object> indexDocument = document();
        indexDocument.put("functions", index);
        writeJson(directory.resolve("index.json"), indexDocument);
    }

    private void exportPcode(List<Function> functions, Path directory)
            throws Exception {
        for (Function function : functions) {
            monitor.checkCancelled();
            List<Object> instructions = new ArrayList<>();
            InstructionIterator iterator = currentProgram
                .getListing()
                .getInstructions(function.getBody(), true);
            while (iterator.hasNext()) {
                Instruction instruction = iterator.next();
                Map<String, Object> instructionEntry = new LinkedHashMap<>();
                instructionEntry.put(
                    "address",
                    addressString(instruction.getAddress())
                );
                instructionEntry.put(
                    "mnemonic",
                    instruction.getMnemonicString()
                );
                List<Object> operations = new ArrayList<>();
                PcodeOp[] pcode = instruction.getPcode(true);
                for (int index = 0; index < pcode.length; index++) {
                    PcodeOp operation = pcode[index];
                    Map<String, Object> operationEntry = new LinkedHashMap<>();
                    operationEntry.put("sequence", index);
                    operationEntry.put("opcode", operation.getOpcode());
                    operationEntry.put("mnemonic", operation.getMnemonic());
                    operationEntry.put(
                        "output",
                        varnodeDocument(operation.getOutput())
                    );
                    List<Object> inputs = new ArrayList<>();
                    for (Varnode input : operation.getInputs()) {
                        inputs.add(varnodeDocument(input));
                    }
                    operationEntry.put("inputs", inputs);
                    operations.add(operationEntry);
                }
                instructionEntry.put("operations", operations);
                instructions.add(instructionEntry);
            }
            String fileName = functionId(function) + ".json";
            Map<String, Object> artifact = document();
            artifact.putAll(functionIdentity(function));
            artifact.put("instructions", instructions);
            writeJson(directory.resolve(fileName), artifact);
        }

        List<Object> index = new ArrayList<>();
        for (Function function : functions) {
            Map<String, Object> indexEntry = functionIdentity(function);
            indexEntry.put("file", functionId(function) + ".json");
            index.add(indexEntry);
        }
        Map<String, Object> indexDocument = document();
        indexDocument.put("functions", index);
        writeJson(directory.resolve("index.json"), indexDocument);
    }

    private void exportDisassembly(List<Function> functions, Path directory)
            throws Exception {
        List<Object> index = new ArrayList<>();
        for (Function function : functions) {
            monitor.checkCancelled();
            List<Object> instructions = new ArrayList<>();
            InstructionIterator iterator = currentProgram
                .getListing()
                .getInstructions(function.getBody(), true);
            while (iterator.hasNext()) {
                monitor.checkCancelled();
                Instruction instruction = iterator.next();
                Map<String, Object> instructionEntry = new LinkedHashMap<>();
                instructionEntry.put(
                    "address",
                    addressString(instruction.getAddress())
                );
                instructionEntry.put("bytes", bytesHex(instruction.getBytes()));
                instructionEntry.put(
                    "mnemonic",
                    instruction.getMnemonicString()
                );
                List<Object> operands = new ArrayList<>();
                for (
                    int operandIndex = 0;
                    operandIndex < instruction.getNumOperands();
                    operandIndex++
                ) {
                    String representation =
                        instruction.getDefaultOperandRepresentation(operandIndex);
                    operands.add(representation == null ? "" : representation);
                }
                instructionEntry.put("operands", operands);
                instructionEntry.put("length", instruction.getLength());
                instructionEntry.put(
                    "flow_type",
                    instruction.getFlowType().toString()
                );
                instructions.add(instructionEntry);
            }

            String fileName = functionId(function) + ".json";
            Map<String, Object> artifact = document();
            artifact.putAll(functionIdentity(function));
            artifact.put("instructions", instructions);
            writeJson(directory.resolve(fileName), artifact);

            Map<String, Object> indexEntry = functionIdentity(function);
            indexEntry.put("file", fileName);
            indexEntry.put("instruction_count", instructions.size());
            index.add(indexEntry);
        }
        Map<String, Object> indexDocument = document();
        indexDocument.put("functions", index);
        writeJson(directory.resolve("index.json"), indexDocument);
    }

    private Map<String, Object> varnodeDocument(Varnode varnode) {
        if (varnode == null) {
            return null;
        }
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("address", addressString(varnode.getAddress()));
        result.put(
            "offset",
            "0x" + Long.toUnsignedString(varnode.getOffset(), 16)
        );
        result.put("size", varnode.getSize());
        String kind = "other";
        if (varnode.isConstant()) {
            kind = "constant";
        }
        else if (varnode.isRegister()) {
            kind = "register";
        }
        else if (varnode.isUnique()) {
            kind = "unique";
        }
        else if (varnode.isAddress()) {
            kind = "memory";
        }
        result.put("kind", kind);
        return result;
    }

    private Map<String, Object> functionIdentity(Function function) {
        Map<String, Object> result = new LinkedHashMap<>();
        result.put("id", functionId(function));
        result.put("name", function.getName());
        result.put("entry", addressString(function.getEntryPoint()));
        return result;
    }

    private String functionId(Function function) {
        return "function_" + safeIdentifier(addressString(function.getEntryPoint()));
    }

    private String safeIdentifier(String value) {
        if (value == null || value.isEmpty()) {
            return "unknown";
        }
        StringBuilder result = new StringBuilder();
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (
                (character >= 'a' && character <= 'z') ||
                (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '_' ||
                character == '-' ||
                character == '.'
            ) {
                result.append(character);
            }
            else {
                result.append('_');
            }
        }
        return result.toString();
    }

    private String addressString(Address address) {
        if (address == null) {
            return null;
        }
        return (
            address.getAddressSpace().getName() +
            ":0x" +
            Long.toUnsignedString(address.getOffset(), 16)
        );
    }

    private String bytesHex(byte[] values) {
        char[] digits = "0123456789abcdef".toCharArray();
        StringBuilder result = new StringBuilder(values.length * 2);
        for (byte value : values) {
            int selected = value & 0xff;
            result.append(digits[selected >>> 4]);
            result.append(digits[selected & 0x0f]);
        }
        return result.toString();
    }

    private String stringValue(Object value) {
        return value == null ? "" : value.toString();
    }

    private void writeJson(Path path, Object value) throws IOException {
        Files.createDirectories(path.getParent());
        byte[] rendered = (Json.render(value) + "\n")
            .getBytes(StandardCharsets.UTF_8);
        Path temporary = Files.createTempFile(
            path.getParent(),
            path.getFileName().toString(),
            ".tmp"
        );
        try {
            Files.write(
                temporary,
                rendered,
                StandardOpenOption.WRITE,
                StandardOpenOption.TRUNCATE_EXISTING
            );
            try {
                Files.move(
                    temporary,
                    path,
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING
                );
            }
            catch (AtomicMoveNotSupportedException exception) {
                Files.move(
                    temporary,
                    path,
                    StandardCopyOption.REPLACE_EXISTING
                );
            }
        }
        finally {
            Files.deleteIfExists(temporary);
        }
    }

    private static final class Json {
        static String render(Object value) {
            StringBuilder output = new StringBuilder();
            append(output, value);
            return output.toString();
        }

        private static void append(StringBuilder output, Object value) {
            if (value == null) {
                output.append("null");
            }
            else if (value instanceof String) {
                appendString(output, (String) value);
            }
            else if (value instanceof Boolean || value instanceof Number) {
                output.append(value.toString());
            }
            else if (value instanceof Map<?, ?>) {
                appendMap(output, (Map<?, ?>) value);
            }
            else if (value instanceof Iterable<?>) {
                appendIterable(output, (Iterable<?>) value);
            }
            else {
                appendString(output, value.toString());
            }
        }

        private static void appendMap(
                StringBuilder output,
                Map<?, ?> values
        ) {
            TreeMap<String, Object> sorted = new TreeMap<>();
            for (Map.Entry<?, ?> entry : values.entrySet()) {
                sorted.put(String.valueOf(entry.getKey()), entry.getValue());
            }
            output.append('{');
            boolean first = true;
            for (Map.Entry<String, Object> entry : sorted.entrySet()) {
                if (!first) {
                    output.append(',');
                }
                first = false;
                appendString(output, entry.getKey());
                output.append(':');
                append(output, entry.getValue());
            }
            output.append('}');
        }

        private static void appendIterable(
                StringBuilder output,
                Iterable<?> values
        ) {
            output.append('[');
            boolean first = true;
            for (Object value : values) {
                if (!first) {
                    output.append(',');
                }
                first = false;
                append(output, value);
            }
            output.append(']');
        }

        private static void appendString(
                StringBuilder output,
                String value
        ) {
            output.append('"');
            for (int index = 0; index < value.length(); index++) {
                char character = value.charAt(index);
                switch (character) {
                    case '"':
                        output.append("\\\"");
                        break;
                    case '\\':
                        output.append("\\\\");
                        break;
                    case '\b':
                        output.append("\\b");
                        break;
                    case '\f':
                        output.append("\\f");
                        break;
                    case '\n':
                        output.append("\\n");
                        break;
                    case '\r':
                        output.append("\\r");
                        break;
                    case '\t':
                        output.append("\\t");
                        break;
                    default:
                        if (character < 0x20) {
                            output.append("\\u");
                            String encoded = Integer.toHexString(character);
                            for (
                                int padding = encoded.length();
                                padding < 4;
                                padding++
                            ) {
                                output.append('0');
                            }
                            output.append(encoded);
                        }
                        else {
                            output.append(character);
                        }
                }
            }
            output.append('"');
        }
    }
}
