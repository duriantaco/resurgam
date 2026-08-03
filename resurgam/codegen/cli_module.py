"""Wrap a generated reconstruction function in the preserved CLI interface."""

from __future__ import annotations

from resurgam.codegen.formatter import GeneratedCode
from resurgam.targets import InputTransport, InterfaceSpec


def generate_cli_module(
    generated: GeneratedCode,
    interface: InterfaceSpec,
) -> GeneratedCode:
    if interface.input_transport is InputTransport.STDIN_JSON:
        load = "input_value = json.load(sys.stdin)"
    elif interface.input_transport is InputTransport.ARGV_JSON:
        load = "input_value = json.loads(sys.argv[1])"
    elif interface.input_transport is InputTransport.STRUCTURED_FILE:
        load = (
            "with open(sys.argv[1], 'r', encoding='utf-8') as input_file:\n"
            "        input_value = json.load(input_file)"
        )
    else:
        raise ValueError(
            "deterministic reconstruction currently supports stdin_json, "
            "argv_json, and structured_file transports"
        )
    wrapper = (
        "\n"
        "import json\n"
        "import sys\n"
        "\n"
        "\n"
        "def main() -> None:\n"
        f"    {load}\n"
        "    output_value = reconstructed(input_value)\n"
        "    json.dump(output_value, sys.stdout, ensure_ascii=False, "
        "sort_keys=True, separators=(',', ':'), allow_nan=False)\n"
        "    sys.stdout.write('\\n')\n"
        "\n"
        "\n"
        "if __name__ == '__main__':\n"
        "    main()\n"
    )
    code = GeneratedCode(str(generated) + wrapper, generated.source_map)
    compile(str(code), "<resurgam-generated-cli>", "exec")
    return code
